require('dotenv').config();
const express = require('express');
const mysql = require('mysql2/promise');
const bcrypt = require('bcryptjs');
const path = require('path');

const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

const db = mysql.createPool({
    host: process.env.DB_HOST || '127.0.0.1',
    port: process.env.DB_PORT || 3306,
    user: process.env.DB_USER || 'root',
    password: process.env.DB_PASSWORD || '',
    database: process.env.DB_NAME || 'blood_bank_db',
    ssl: process.env.DB_SSL === 'true' ? { minVersion: 'TLSv1.2', rejectUnauthorized: true } : undefined
});

// ================= USER AUTHENTICATION =================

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

// ================= USER BLOOD REQUESTS & COLLECTION =================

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
        const collectionStatus = status === 'Available' ? 'Pending' : 'Unavailable';

        const [insertResult] = await db.query(
            `INSERT INTO blood_requests (user_id, patient_name, city, contact, blood_group, units_required, availability_status, collection_status)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
            [userId, patientName, city, contact, bloodGroup, units, status, collectionStatus]
        );

        res.json({
            requestId: insertResult.insertId,
            unitsRequired: units,
            availabilityStatus: status,
            totalAvailableUnits,
            matchingBanks: matchingUnits
        });
    } catch (err) {
        res.status(500).json({ message: 'Database error', error: err.message });
    }
});

// User directly collects blood from a specific blood bank unit
app.post('/api/user/collect-blood', async (req, res) => {
    const { requestId, unitId, bankId, unitsToCollect } = req.body;
    const units = parseInt(unitsToCollect, 10);
    if (!units || units <= 0) {
        return res.status(400).json({ message: 'Invalid units quantity' });
    }

    const conn = await db.getConnection();
    try {
        await conn.beginTransaction();

        const [reqRows] = await conn.query(
            'SELECT * FROM blood_requests WHERE request_id = ? AND collection_status = "Pending"',
            [requestId]
        );
        if (reqRows.length === 0) {
            await conn.rollback();
            return res.status(400).json({ message: 'This request is already collected or invalid.' });
        }

        const [upd] = await conn.query(
            `UPDATE blood_inventory
             SET available_quantity = available_quantity - ?,
                 available_status = CASE WHEN (available_quantity - ?) <= 0 THEN 'Not Available' ELSE available_status END
             WHERE unit_id = ? AND bank_id = ? AND available_quantity >= ? AND available_status = 'Available'`,
            [units, units, unitId, bankId, units]
        );

        if (upd.affectedRows === 0) {
            await conn.rollback();
            return res.status(400).json({ message: 'This blood unit does not have enough available quantity.' });
        }

        await conn.query(
            `UPDATE blood_requests
             SET bank_id = ?, unit_id = ?, collection_status = 'Collected'
             WHERE request_id = ?`,
            [bankId, unitId, requestId]
        );

        await conn.commit();
        res.json({ message: `Successfully collected ${units} unit(s) from ${unitId}! Stock has been reduced.` });
    } catch (err) {
        await conn.rollback();
        res.status(500).json({ message: 'Database error', error: err.message });
    } finally {
        conn.release();
    }
});

app.get('/api/user/requests/:userId', async (req, res) => {
    try {
        const [rows] = await db.query(
            `SELECT br.*, bb.bank_name
             FROM blood_requests br
             LEFT JOIN blood_banks bb ON br.bank_id = bb.id
             WHERE br.user_id = ?
             ORDER BY br.request_date DESC`,
            [req.params.userId]
        );
        res.json(rows);
    } catch (err) {
        res.status(500).json({ message: 'Database error', error: err.message });
    }
});

// ================= ADMIN (BLOOD BANK) AUTHENTICATION =================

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

// ================= ADMIN BLOOD INVENTORY & REQUEST MANAGEMENT =================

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
            `SELECT br.*, bb.bank_name
             FROM blood_requests br
             LEFT JOIN blood_banks bb ON br.bank_id = bb.id
             ORDER BY br.request_date DESC`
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

// Admin manually reduces quantity when blood is collected/issued
app.patch('/api/admin/blood-details/:unitId/reduce', async (req, res) => {
    const amount = parseInt(req.body.amount, 10);
    if (!amount || amount <= 0) {
        return res.status(400).json({ message: 'Enter a valid quantity to reduce (at least 1).' });
    }
    try {
        const [upd] = await db.query(
            `UPDATE blood_inventory
             SET available_quantity = available_quantity - ?,
                 available_status = CASE WHEN (available_quantity - ?) <= 0 THEN 'Not Available' ELSE available_status END
             WHERE unit_id = ? AND available_quantity >= ?`,
            [amount, amount, req.params.unitId, amount]
        );
        if (upd.affectedRows === 0) {
            return res.status(400).json({ message: 'Cannot reduce more than available quantity!' });
        }
        res.json({ message: `Reduced ${amount} unit(s) successfully!` });
    } catch (err) {
        res.status(500).json({ message: 'Database error', error: err.message });
    }
});

// Admin marks a pending User Request as Collected & auto-deducts from this bank's matching units (FEFO)
app.post('/api/admin/collect-request/:requestId', async (req, res) => {
    const { bankId } = req.body;
    const requestId = req.params.requestId;

    const conn = await db.getConnection();
    try {
        await conn.beginTransaction();

        const [reqRows] = await conn.query(
            'SELECT * FROM blood_requests WHERE request_id = ? AND collection_status = "Pending"',
            [requestId]
        );
        if (reqRows.length === 0) {
            await conn.rollback();
            return res.status(400).json({ message: 'Request not found or already collected.' });
        }

        const bloodReq = reqRows[0];
        let remaining = bloodReq.units_required;

        const [units] = await conn.query(
            `SELECT * FROM blood_inventory
             WHERE bank_id = ?
               AND blood_group = ?
               AND available_status = 'Available'
               AND screening_status = 'Safe'
               AND expiry_date >= CURDATE()
               AND available_quantity > 0
             ORDER BY expiry_date ASC`,
            [bankId, bloodReq.blood_group]
        );

        const totalBankUnits = units.reduce((sum, u) => sum + u.available_quantity, 0);
        if (totalBankUnits < remaining) {
            await conn.rollback();
            return res.status(400).json({
                message: `Your blood bank only has ${totalBankUnits} safe ${bloodReq.blood_group} unit(s), but ${remaining} required.`
            });
        }

        const usedUnitIds = [];
        for (const u of units) {
            if (remaining <= 0) break;
            const deduct = Math.min(remaining, u.available_quantity);
            await conn.query(
                `UPDATE blood_inventory
                 SET available_quantity = available_quantity - ?,
                     available_status = CASE WHEN (available_quantity - ?) <= 0 THEN 'Not Available' ELSE available_status END
                 WHERE unit_id = ?`,
                [deduct, deduct, u.unit_id]
            );
            usedUnitIds.push(u.unit_id);
            remaining -= deduct;
        }

        await conn.query(
            `UPDATE blood_requests
             SET bank_id = ?, unit_id = ?, collection_status = 'Collected'
             WHERE request_id = ?`,
            [bankId, usedUnitIds.join(', '), requestId]
        );

        await conn.commit();
        res.json({ message: `Marked as Collected! Deducted ${bloodReq.units_required} unit(s) from ${usedUnitIds.join(', ')}.` });
    } catch (err) {
        await conn.rollback();
        res.status(500).json({ message: 'Database error', error: err.message });
    } finally {
        conn.release();
    }
});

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