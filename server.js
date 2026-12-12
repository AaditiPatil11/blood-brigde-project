require('dotenv').config();
const express = require('express');
const mysql = require('mysql2/promise');
const bcrypt = require('bcryptjs');
const path = require('path');

const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// Database Connection Pool (Works locally with .env AND online with Render/TiDB)
const db = mysql.createPool({
    host: process.env.DB_HOST || '127.0.0.1',
    port: process.env.DB_PORT || 3306,
    user: process.env.DB_USER || 'root',
    password: process.env.DB_PASSWORD || '',
    database: process.env.DB_NAME || 'blood_bank_db',
    ssl: process.env.DB_SSL === 'true' ? { minVersion: 'TLSv1.2', rejectUnauthorized: true } : undefined
});

// ================= USER AUTHENTICATION =================

// 1. User New Login (Registration)
app.post('/api/user/register', async (req, res) => {
    const { email, username, password } = req.body;
    if (!email || !username || !password) {
        return res.status(400).json({ message: 'All fields are required' });
    }
    try {
        const hashedPassword = await bcrypt.hash(password, 10);
        const [result] = await db.query(
            'INSERT INTO users (email, username, password) VALUES (?, ?, ?)',
            [email, username, hashedPassword]
        );
        res.status(201).json({ message: 'User registered successfully!', userId: result.insertId, username });
    } catch (err) {
        if (err.code === 'ER_DUP_ENTRY') {
            return res.status(400).json({ message: 'Email or Username already exists!' });
        }
        res.status(500).json({ message: 'Database error', error: err.message });
    }
});

// 2. User Existing Login (Matches Email + Username + Password)
app.post('/api/user/login', async (req, res) => {
    const { email, username, password } = req.body;
    try {
        const [rows] = await db.query(
            'SELECT * FROM users WHERE email = ? AND username = ?',
            [email, username]
        );
        if (rows.length === 0) {
            return res.status(401).json({ message: 'Invalid Email ID or Username' });
        }
        const user = rows[0];
        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) {
            return res.status(401).json({ message: 'Incorrect Password' });
        }
        res.json({ message: 'Login successful', userId: user.id, username: user.username, email: user.email });
    } catch (err) {
        res.status(500).json({ message: 'Server error', error: err.message });
    }
});

// 3. User Forgot Password
app.post('/api/user/forgot-password', async (req, res) => {
    const { email, username, newPassword } = req.body;
    try {
        const [rows] = await db.query(
            'SELECT * FROM users WHERE email = ? AND username = ?',
            [email, username]
        );
        if (rows.length === 0) {
            return res.status(404).json({ message: 'No user found with matching Email ID and Username' });
        }
        const hashedPassword = await bcrypt.hash(newPassword, 10);
        await db.query('UPDATE users SET password = ? WHERE id = ?', [hashedPassword, rows[0].id]);
        res.json({ message: 'Password updated successfully! You can now login.' });
    } catch (err) {
        res.status(500).json({ message: 'Server error', error: err.message });
    }
});

// ================= USER BLOOD REQUESTS =================

// 4. Submit Blood Request & Check Availability
app.post('/api/user/request-blood', async (req, res) => {
    const { userId, patientName, city, contact, bloodGroup, unitsRequired } = req.body;
    const units = parseInt(unitsRequired, 10);

    try {
        const [matchingUnits] = await db.query(
            `SELECT bi.*, bb.bank_name, bb.city AS bank_city, bb.contact AS bank_contact
             FROM blood_inventory bi
             JOIN blood_banks bb ON bi.bank_id = bb.id
             WHERE bi.blood_group = ?
               AND bi.available_status = 'Available'
               AND bi.screening_status = 'Safe'
               AND bi.expiry_date >= CURDATE()
               AND bi.available_quantity > 0
             ORDER BY (LOWER(bb.city) = LOWER(?)) DESC, bi.expiry_date ASC`,
            [bloodGroup, city]
        );

        const totalAvailableUnits = matchingUnits.reduce((sum, item) => sum + item.available_quantity, 0);
        const status = totalAvailableUnits >= units ? 'Available' : 'Not Available';

        await db.query(
            `INSERT INTO blood_requests (user_id, patient_name, city, contact, blood_group, units_required, availability_status)
             VALUES (?, ?, ?, ?, ?, ?, ?)`,
            [userId, patientName, city, contact, bloodGroup, units, status]
        );

        res.json({
            availabilityStatus: status,
            totalAvailableUnits,
            matchingBanks: matchingUnits
        });
    } catch (err) {
        res.status(500).json({ message: 'Database error', error: err.message });
    }
});

// 5. Get User's Past Requests
app.get('/api/user/requests/:userId', async (req, res) => {
    try {
        const [rows] = await db.query(
            'SELECT * FROM blood_requests WHERE user_id = ? ORDER BY request_date DESC',
            [req.params.userId]
        );
        res.json(rows);
    } catch (err) {
        res.status(500).json({ message: 'Database error', error: err.message });
    }
});

// ================= ADMIN (BLOOD BANK) AUTHENTICATION =================

// 6. Admin New Login (Blood Bank Registration)
app.post('/api/admin/register', async (req, res) => {
    const { bankName, city, contact, email, username, password } = req.body;
    try {
        const hashedPassword = await bcrypt.hash(password, 10);
        const [result] = await db.query(
            `INSERT INTO blood_banks (bank_name, city, contact, email, username, password)
             VALUES (?, ?, ?, ?, ?, ?)`,
            [bankName, city, contact, email, username, hashedPassword]
        );
        res.status(201).json({ message: 'Blood Bank registered successfully!', bankId: result.insertId });
    } catch (err) {
        if (err.code === 'ER_DUP_ENTRY') {
            return res.status(400).json({ message: 'Email or Username already exists!' });
        }
        res.status(500).json({ message: 'Database error', error: err.message });
    }
});

// 7. Admin Existing Login
app.post('/api/admin/login', async (req, res) => {
    const { username, password } = req.body;
    try {
        const [rows] = await db.query(
            'SELECT * FROM blood_banks WHERE username = ? OR email = ?',
            [username, username]
        );
        if (rows.length === 0) {
            return res.status(401).json({ message: 'Blood Bank Admin not found' });
        }
        const bank = rows[0];
        const isMatch = await bcrypt.compare(password, bank.password);
        if (!isMatch) {
            return res.status(401).json({ message: 'Incorrect Password' });
        }
        res.json({
            message: 'Admin login successful',
            bankId: bank.id,
            bankName: bank.bank_name,
            city: bank.city,
            contact: bank.contact,
            email: bank.email
        });
    } catch (err) {
        res.status(500).json({ message: 'Server error', error: err.message });
    }
});

// ================= ADMIN BLOOD INVENTORY & PRESENT DETAILS =================

// 8. Show Present Details (Bank Info + Inventory + Incoming User Requests)
app.get('/api/admin/dashboard/:bankId', async (req, res) => {
    const bankId = req.params.bankId;
    try {
        const [bankDetails] = await db.query(
            'SELECT id, bank_name, city, contact, email, username FROM blood_banks WHERE id = ?',
            [bankId]
        );
        const [inventory] = await db.query(
            'SELECT * FROM blood_inventory WHERE bank_id = ? ORDER BY expiry_date ASC',
            [bankId]
        );
        const [requests] = await db.query(
            'SELECT * FROM blood_requests ORDER BY request_date DESC'
        );
        res.json({
            bankDetails: bankDetails[0],
            inventory,
            requests
        });
    } catch (err) {
        res.status(500).json({ message: 'Database error', error: err.message });
    }
});

// 9. Enter Blood Details Form
app.post('/api/admin/blood-details', async (req, res) => {
    const {
        unitId, bankId, bloodGroup, availableQuantity,
        collectionDate, expiryDate, screeningStatus, availableStatus
    } = req.body;

    try {
        await db.query(
            `INSERT INTO blood_inventory
             (unit_id, bank_id, blood_group, available_quantity, collection_date, expiry_date, screening_status, available_status)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
            [unitId, bankId, bloodGroup, availableQuantity, collectionDate, expiryDate, screeningStatus, availableStatus]
        );
        res.status(201).json({ message: 'Blood details added successfully!' });
    } catch (err) {
        if (err.code === 'ER_DUP_ENTRY') {
            return res.status(400).json({ message: 'Blood Unit ID already exists!' });
        }
        res.status(500).json({ message: 'Database error', error: err.message });
    }
});

// 10. Delete a Blood Unit
app.delete('/api/admin/blood-details/:unitId', async (req, res) => {
    try {
        await db.query('DELETE FROM blood_inventory WHERE unit_id = ?', [req.params.unitId]);
        res.json({ message: 'Blood unit deleted.' });
    } catch (err) {
        res.status(500).json({ message: 'Database error', error: err.message });
    }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
    console.log(`Server running at http://localhost:${PORT}`);
});