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

// Auto-verify tables and columns on startup (prevents missing column errors)
async function initDatabase() {
    try {
        await db.query(`CREATE TABLE IF NOT EXISTS users (
            id INT AUTO_INCREMENT PRIMARY KEY,
            email VARCHAR(100) UNIQUE NOT NULL,
            username VARCHAR(50) UNIQUE NOT NULL,
            password VARCHAR(255) NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )`);

        await db.query(`CREATE TABLE IF NOT EXISTS blood_banks (
            id INT AUTO_INCREMENT PRIMARY KEY,
            bank_name VARCHAR(100) NOT NULL,
            city VARCHAR(100) NOT NULL,
            contact VARCHAR(20) NOT NULL,
            email VARCHAR(100) UNIQUE NOT NULL,
            username VARCHAR(50) UNIQUE NOT NULL,
            password VARCHAR(255) NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )`);

        await db.query(`CREATE TABLE IF NOT EXISTS blood_inventory (
            unit_id VARCHAR(50) PRIMARY KEY,
            bank_id INT NOT NULL,
            blood_group VARCHAR(10) NOT NULL,
            available_quantity INT NOT NULL,
            collection_date DATE NOT NULL,
            expiry_date DATE NOT NULL,
            screening_status VARCHAR(30) NOT NULL,
            available_status VARCHAR(30) NOT NULL,
            FOREIGN KEY (bank_id) REFERENCES blood_banks(id) ON DELETE CASCADE
        )`);

        await db.query(`CREATE TABLE IF NOT EXISTS blood_requests (
            request_id INT AUTO_INCREMENT PRIMARY KEY,
            user_id INT NOT NULL,
            patient_name VARCHAR(100) NOT NULL,
            city VARCHAR(100) NOT NULL,
            contact VARCHAR(20) NOT NULL,
            blood_group VARCHAR(10) NOT NULL,
            units_required INT NOT NULL,
            availability_status VARCHAR(30) NOT NULL,
            bank_id INT NULL,
            unit_id VARCHAR(50) NULL,
            collection_status VARCHAR(30) DEFAULT 'Pending',
            request_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        )`);

        const [c1] = await db.query("SHOW COLUMNS FROM blood_requests LIKE 'bank_id'");
        if (c1.length === 0) await db.query("ALTER TABLE blood_requests ADD COLUMN bank_id INT NULL");

        const [c2] = await db.query("SHOW COLUMNS FROM blood_requests LIKE 'unit_id'");
        if (c2.length === 0) await db.query("ALTER TABLE blood_requests ADD COLUMN unit_id VARCHAR(50) NULL");

        const [c3] = await db.query("SHOW COLUMNS FROM blood_requests LIKE 'collection_status'");
        if (c3.length === 0) await db.query("ALTER TABLE blood_requests ADD COLUMN collection_status VARCHAR(30) DEFAULT 'Pending'");

        console.log('Database tables verified successfully.');
    } catch (err) {
        console.error('Database init warning:', err.message);
    }
}

// Re-check all uncollected requests against live safe inventory
async function syncPendingRequests() {
    const [pendingReqs] = await db.query(
        "SELECT request_id, blood_group, units_required, availability_status, collection_status FROM blood_requests WHERE collection_status != 'Collected'"
    );
    if (pendingReqs.length === 0) return;

    const [stockRows] = await db.query(
        `SELECT blood_group, COALESCE(SUM(available_quantity), 0) AS total_units
         FROM blood_inventory
         WHERE available_status = 'Available'
           AND screening_status = 'Safe'
           AND expiry_date >= CURDATE()
           AND available_quantity > 0
         GROUP BY blood_group`
    );

    const stockMap = {};
    for (const row of stockRows) {
        stockMap[row.blood_group] = Number(row.total_units);
    }

    for (const r of pendingReqs) {
        const availableUnits = stockMap[r.blood_group] || 0;
        const newAvail = availableUnits >= r.units_required ? 'Available' : 'Not Available';
        const newCol = newAvail === 'Available' ? 'Pending' : 'Unavailable';

        if (r.availability_status !== newAvail || r.collection_status !== newCol) {
            await db.query(
                'UPDATE blood_requests SET availability_status = ?, collection_status = ? WHERE request_id = ?',
                [newAvail, newCol, r.request_id]
            );
        }
    }
}

// ================= USER AUTHENTICATION =================

app.post('/api/user/register', async (req, res) => {
    const email = (req.body.email || '').trim().toLowerCase();
    const username = (req.body.username || '').trim();
    const password = req.body.password || '';

    if (!email || !username || !password) {
        return res.status(400).json({ message: 'All fields are required.' });
    }
    if (password.length < 8) {
        return res.status(400).json({ message: 'Password must be at least 8 characters/digits long.' });
    }

    try {
        // Case-insensitive check so duplicates aren't created on TiDB
        const [existing] = await db.query(
            'SELECT id FROM users WHERE LOWER(email) = LOWER(?) OR LOWER(username) = LOWER(?)',
            [email, username]
        );
        if (existing.length > 0) {
            return res.status(400).json({ message: 'Email ID or Username already exists!' });
        }

        const hashedPassword = await bcrypt.hash(password, 10);
        const [result] = await db.query(
            'INSERT INTO users (email, username, password) VALUES (?, ?, ?)',
            [email, username, hashedPassword]
        );
        res.status(201).json({ message: 'Registered successfully! Switching to login...', userId: result.insertId, username });
    } catch (err) {
        res.status(500).json({ message: 'Database error: ' + err.message });
    }
});

app.post('/api/user/login', async (req, res) => {
    const email = (req.body.email || '').trim().toLowerCase();
    const username = (req.body.username || '').trim();
    const password = req.body.password || '';

    if (!email || !username || !password) {
        return res.status(400).json({ message: 'Please enter Email ID, Username, and Password.' });
    }

    try {
        const [rows] = await db.query(
            'SELECT * FROM users WHERE LOWER(email) = LOWER(?) AND LOWER(username) = LOWER(?)',
            [email, username]
        );
        if (rows.length === 0) {
            return res.status(401).json({ message: 'No account found with that Email ID & Username.' });
        }
        const user = rows[0];
        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) {
            return res.status(401).json({ message: 'Incorrect Password.' });
        }
        res.json({ message: 'Login successful', userId: user.id, username: user.username, email: user.email });
    } catch (err) {
        res.status(500).json({ message: 'Server error: ' + err.message });
    }
});

app.post('/api/user/forgot-password', async (req, res) => {
    const email = (req.body.email || '').trim().toLowerCase();
    const username = (req.body.username || '').trim();
    const newPassword = req.body.newPassword || '';

    if (newPassword.length < 8) {
        return res.status(400).json({ message: 'New password must be at least 8 characters/digits long.' });
    }

    try {
        const [rows] = await db.query(
            'SELECT * FROM users WHERE LOWER(email) = LOWER(?) AND LOWER(username) = LOWER(?)',
            [email, username]
        );
        if (rows.length === 0) {
            return res.status(404).json({ message: 'No user found with matching Email ID and Username.' });
        }
        const hashedPassword = await bcrypt.hash(newPassword, 10);
        await db.query('UPDATE users SET password = ? WHERE id = ?', [hashedPassword, rows[0].id]);
        res.json({ message: 'Password updated successfully! You can now login.' });
    } catch (err) {
        res.status(500).json({ message: 'Server error: ' + err.message });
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
            [userId, patientName.trim(), city.trim(), contact.trim(), bloodGroup, units, status, collectionStatus]
        );

        res.json({
            requestId: insertResult.insertId,
            unitsRequired: units,
            availabilityStatus: status,
            totalAvailableUnits,
            matchingBanks: matchingUnits
        });
    } catch (err) {
        res.status(500).json({ message: 'Database error: ' + err.message });
    }
});

// Fetch matching banks for an existing request (used when a Not Available request turns Available!)
app.get('/api/user/matching-banks/:requestId', async (req, res) => {
    try {
        const [reqs] = await db.query('SELECT * FROM blood_requests WHERE request_id = ?', [req.params.requestId]);
        if (reqs.length === 0) return res.status(404).json({ message: 'Request not found' });

        const r = reqs[0];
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
            [r.blood_group, r.city]
        );

        const totalAvailableUnits = matchingUnits.reduce((sum, item) => sum + item.available_quantity, 0);
        res.json({
            requestId: r.request_id,
            unitsRequired: r.units_required,
            totalAvailableUnits,
            matchingBanks: matchingUnits
        });
    } catch (err) {
        res.status(500).json({ message: 'Database error: ' + err.message });
    }
});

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
            "SELECT * FROM blood_requests WHERE request_id = ? AND collection_status = 'Pending'",
            [requestId]
        );
        if (reqRows.length === 0) {
            await conn.rollback();
            return res.status(400).json({ message: 'This request is already collected or unavailable.' });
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
            "UPDATE blood_requests SET bank_id = ?, unit_id = ?, collection_status = 'Collected' WHERE request_id = ?",
            [bankId, unitId, requestId]
        );

        await conn.commit();
        await syncPendingRequests();
        res.json({ message: `Successfully collected ${units} unit(s) from ${unitId}! Stock has been reduced.` });
    } catch (err) {
        await conn.rollback();
        res.status(500).json({ message: 'Database error: ' + err.message });
    } finally {
        conn.release();
    }
});

app.get('/api/user/requests/:userId', async (req, res) => {
    try {
        await syncPendingRequests();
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
        res.status(500).json({ message: 'Database error: ' + err.message });
    }
});

// ================= ADMIN (BLOOD BANK) AUTHENTICATION =================

app.post('/api/admin/register', async (req, res) => {
    const bankName = (req.body.bankName || '').trim();
    const city = (req.body.city || '').trim();
    const contact = (req.body.contact || '').trim();
    const email = (req.body.email || '').trim().toLowerCase();
    const username = (req.body.username || '').trim();
    const password = req.body.password || '';

    if (!bankName || !city || !contact || !email || !username || !password) {
        return res.status(400).json({ message: 'All fields are required.' });
    }
    if (password.length < 8) {
        return res.status(400).json({ message: 'Password must be at least 8 characters/digits long.' });
    }

    try {
        const [existing] = await db.query(
            'SELECT id FROM blood_banks WHERE LOWER(email) = LOWER(?) OR LOWER(username) = LOWER(?)',
            [email, username]
        );
        if (existing.length > 0) {
            return res.status(400).json({ message: 'Email ID or Username already exists!' });
        }

        const hashedPassword = await bcrypt.hash(password, 10);
        const [result] = await db.query(
            `INSERT INTO blood_banks (bank_name, city, contact, email, username, password)
             VALUES (?, ?, ?, ?, ?, ?)`,
            [bankName, city, contact, email, username, hashedPassword]
        );
        res.status(201).json({ message: 'Blood Bank registered! Switching to login...', bankId: result.insertId });
    } catch (err) {
        res.status(500).json({ message: 'Database error: ' + err.message });
    }
});

app.post('/api/admin/login', async (req, res) => {
    const identifier = (req.body.username || '').trim();
    const password = req.body.password || '';

    try {
        const [rows] = await db.query(
            'SELECT * FROM blood_banks WHERE LOWER(username) = LOWER(?) OR LOWER(email) = LOWER(?)',
            [identifier, identifier]
        );
        if (rows.length === 0) {
            return res.status(401).json({ message: 'Blood Bank Admin not found.' });
        }
        const bank = rows[0];
        const isMatch = await bcrypt.compare(password, bank.password);
        if (!isMatch) {
            return res.status(401).json({ message: 'Incorrect Password.' });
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
        res.status(500).json({ message: 'Server error: ' + err.message });
    }
});

// ================= ADMIN BLOOD INVENTORY & REQUEST MANAGEMENT =================

app.get('/api/admin/dashboard/:bankId', async (req, res) => {
    const bankId = req.params.bankId;
    try {
        await syncPendingRequests();
        const [bankDetails] = await db.query(
            'SELECT id, bank_name, city, contact, email, username FROM blood_banks WHERE id = ?',
            [bankId]
        );
        if (bankDetails.length === 0) {
            return res.status(404).json({ message: 'Blood Bank account not found. Please log in again.' });
        }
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
        res.status(500).json({ message: 'Database error: ' + err.message });
    }
});

app.post('/api/admin/blood-details', async (req, res) => {
    const unitId = (req.body.unitId || '').trim();
    const bankId = parseInt(req.body.bankId, 10);
    const bloodGroup = req.body.bloodGroup;
    const availableQuantity = parseInt(req.body.availableQuantity, 10);
    const collectionDate = req.body.collectionDate;
    const expiryDate = req.body.expiryDate;
    const screeningStatus = req.body.screeningStatus;
    const availableStatus = req.body.availableStatus;

    if (!unitId || !bankId || !bloodGroup || !availableQuantity || !collectionDate || !expiryDate) {
        return res.status(400).json({ message: 'Please fill in all blood detail fields.' });
    }
    if (expiryDate < collectionDate) {
        return res.status(400).json({ message: 'Expiry Date cannot be earlier than Collection Date!' });
    }

    try {
        await db.query(
            `INSERT INTO blood_inventory
             (unit_id, bank_id, blood_group, available_quantity, collection_date, expiry_date, screening_status, available_status)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
            [unitId, bankId, bloodGroup, availableQuantity, collectionDate, expiryDate, screeningStatus, availableStatus]
        );
        await syncPendingRequests();
        res.status(201).json({ message: 'Blood details added! Matching user requests updated automatically.' });
    } catch (err) {
        if (err.code === 'ER_DUP_ENTRY') {
            return res.status(400).json({ message: 'Blood Unit ID already exists! Try a new ID like BU-102.' });
        }
        res.status(500).json({ message: 'Database error: ' + err.message });
    }
});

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
        await syncPendingRequests();
        res.json({ message: `Reduced ${amount} unit(s) successfully!` });
    } catch (err) {
        res.status(500).json({ message: 'Database error: ' + err.message });
    }
});

app.post('/api/admin/collect-request/:requestId', async (req, res) => {
    const { bankId } = req.body;
    const requestId = req.params.requestId;

    const conn = await db.getConnection();
    try {
        await conn.beginTransaction();

        const [reqRows] = await conn.query(
            "SELECT * FROM blood_requests WHERE request_id = ? AND collection_status = 'Pending'",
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
            "UPDATE blood_requests SET bank_id = ?, unit_id = ?, collection_status = 'Collected' WHERE request_id = ?",
            [bankId, usedUnitIds.join(', '), requestId]
        );

        await conn.commit();
        await syncPendingRequests();
        res.json({ message: `Marked as Collected! Deducted ${bloodReq.units_required} unit(s) from ${usedUnitIds.join(', ')}.` });
    } catch (err) {
        await conn.rollback();
        res.status(500).json({ message: 'Database error: ' + err.message });
    } finally {
        conn.release();
    }
});

app.delete('/api/admin/blood-details/:unitId', async (req, res) => {
    try {
        await db.query('DELETE FROM blood_inventory WHERE unit_id = ?', [req.params.unitId]);
        await syncPendingRequests();
        res.json({ message: 'Blood unit deleted.' });
    } catch (err) {
        res.status(500).json({ message: 'Database error: ' + err.message });
    }
});

const PORT = process.env.PORT || 3000;
initDatabase().then(() => {
    app.listen(PORT, () => {
        console.log(`Server running at http://localhost:${PORT}`);
    });
});