// ============================================
// WORKOUTLOG API SERVER
// Copy this ENTIRE file into your server.js
// ============================================

const express = require('express');
const mysql = require('mysql2');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
require('dotenv').config();

const app = express();
app.use(cors());
app.use(express.json());

// Database connection
const db = mysql.createPool({
    host: process.env.DB_HOST || 'localhost',
    port: process.env.DB_PORT || 3307,
    user: process.env.DB_USER || 'root',
    password: process.env.DB_PASSWORD || 'password123',
    database: process.env.DB_NAME || 'workoutlog_db',
    waitForConnections: true,
    connectionLimit: 10,
    queueLimit: 0
});

// Test database connection
db.getConnection((err, connection) => {
    if (err) {
        console.error('❌ Database connection failed:', err.message);
        console.error('Make sure MySQL is running on port 3307');
    } else {
        console.log('✅ Connected to MySQL database');
        connection.release();
    }
});

// ============ HELPER: Verify Token ============
const authenticateToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];

    if (!token) {
        return res.status(401).json({ error: 'Access denied. Please login first.' });
    }

    jwt.verify(token, process.env.JWT_SECRET || 'workoutlog_secret_key_2024', (err, user) => {
        if (err) {
            return res.status(403).json({ error: 'Invalid or expired token. Please login again.' });
        }
        req.userId = user.userId;
        next();
    });
};

// ============ REGISTER ============
app.post('/api/register', async (req, res) => {
    const { username, email, password } = req.body;

    // Validation
    if (!username || !email || !password) {
        return res.status(400).json({ error: 'All fields are required' });
    }
    if (password.length < 4) {
        return res.status(400).json({ error: 'Password must be at least 4 characters' });
    }

    try {
        const checkQuery = 'SELECT id FROM users WHERE username = ? OR email = ?';
        db.query(checkQuery, [username, email], async (err, results) => {
            if (err) return res.status(500).json({ error: 'Database error' });
            
            if (results.length > 0) {
                return res.status(400).json({ error: 'Username or email already exists' });
            }

            const hashedPassword = await bcrypt.hash(password, 10);
            const insertQuery = 'INSERT INTO users (username, email, password) VALUES (?, ?, ?)';
            
            db.query(insertQuery, [username, email, hashedPassword], (err, result) => {
                if (err) return res.status(500).json({ error: 'Registration failed' });
                res.json({ success: true, message: 'Registration successful!' });
            });
        });
    } catch (error) {
        res.status(500).json({ error: 'Server error' });
    }
});

// ============ LOGIN ============
app.post('/api/login', (req, res) => {
    const { username, password } = req.body;

    if (!username || !password) {
        return res.status(400).json({ error: 'Username and password required' });
    }

    const query = 'SELECT id, username, email, password FROM users WHERE username = ? OR email = ?';
    db.query(query, [username, username], async (err, results) => {
        if (err) return res.status(500).json({ error: 'Database error' });

        if (results.length === 0) {
            return res.status(401).json({ error: 'Invalid username or password' });
        }

        const user = results[0];
        const validPassword = await bcrypt.compare(password, user.password);

        if (!validPassword) {
            return res.status(401).json({ error: 'Invalid username or password' });
        }

        const token = jwt.sign(
            { userId: user.id, username: user.username },
            process.env.JWT_SECRET || 'workoutlog_secret_key_2024',
            { expiresIn: '7d' }
        );

        res.json({
            success: true,
            token: token,
            user: {
                id: user.id,
                username: user.username,
                email: user.email
            }
        });
    });
});

// ============ GET ALL WORKOUTS ============
app.get('/api/workouts', authenticateToken, (req, res) => {
    const query = 'SELECT * FROM workouts WHERE user_id = ? ORDER BY workout_date DESC, created_at DESC';
    
    db.query(query, [req.userId], (err, results) => {
        if (err) return res.status(500).json({ error: 'Failed to fetch workouts' });
        res.json(results);
    });
});

// ============ ADD WORKOUT ============
app.post('/api/workouts', authenticateToken, (req, res) => {
    const { exercise_name, weight, sets, reps, notes } = req.body;
    
    // Use server's current date instead of client date
    const serverDate = new Date();
    const workout_date = serverDate.toISOString().split('T')[0]; // YYYY-MM-DD

    if (!exercise_name || !weight || !sets || !reps) {
        return res.status(400).json({ error: 'All fields except notes are required' });
    }

    const query = `INSERT INTO workouts (user_id, exercise_name, weight, sets, reps, notes, workout_date) 
                   VALUES (?, ?, ?, ?, ?, ?, ?)`;
    
    db.query(query, [req.userId, exercise_name, weight, sets, reps, notes || null, workout_date], (err, result) => {
        if (err) return res.status(500).json({ error: 'Failed to save workout' });
        res.status(201).json({ success: true, message: 'Workout saved!', workoutId: result.insertId });
    });
});

// ============ UPDATE WORKOUT ============
app.put('/api/workouts/:id', authenticateToken, (req, res) => {
    const workoutId = req.params.id;
    const { exercise_name, weight, sets, reps, notes, workout_date } = req.body;

    console.log("Update request received:");
    console.log("Workout ID:", workoutId);
    console.log("User ID:", req.userId);
    console.log("Data:", { exercise_name, weight, sets, reps, notes, workout_date });

    // First verify workout belongs to user
    const checkQuery = 'SELECT id FROM workouts WHERE id = ? AND user_id = ?';
    db.query(checkQuery, [workoutId, req.userId], (err, results) => {
        if (err) {
            console.error("Check error:", err);
            return res.status(500).json({ error: 'Database error' });
        }
        if (results.length === 0) {
            console.log("Workout not found for user");
            return res.status(404).json({ error: 'Workout not found' });
        }

        // Update the workout
        const updateQuery = `UPDATE workouts 
                             SET exercise_name = ?, weight = ?, sets = ?, reps = ?, notes = ?, workout_date = ? 
                             WHERE id = ? AND user_id = ?`;
        
        db.query(updateQuery, [exercise_name, weight, sets, reps, notes || null, workout_date, workoutId, req.userId], (err, result) => {
            if (err) {
                console.error("Update error:", err);
                return res.status(500).json({ error: 'Update failed: ' + err.message });
            }
            
            console.log("Update result:", result);
            res.json({ success: true, message: 'Workout updated!' });
        });
    });
});

// ============ DELETE WORKOUT ============
app.delete('/api/workouts/:id', authenticateToken, (req, res) => {
    const workoutId = req.params.id;

    const deleteQuery = 'DELETE FROM workouts WHERE id = ? AND user_id = ?';
    db.query(deleteQuery, [workoutId, req.userId], (err, result) => {
        if (err) return res.status(500).json({ error: 'Delete failed' });
        if (result.affectedRows === 0) return res.status(404).json({ error: 'Workout not found' });
        res.json({ success: true, message: 'Workout deleted!' });
    });
});

// ============ GET STATS FOR DASHBOARD ============
app.get('/api/stats', authenticateToken, (req, res) => {
    const queries = {
        totalWorkouts: 'SELECT COUNT(*) as total FROM workouts WHERE user_id = ?',
        totalVolume: 'SELECT SUM(weight * sets * reps) as volume FROM workouts WHERE user_id = ?',
        weeklyCount: 'SELECT COUNT(*) as count FROM workouts WHERE user_id = ? AND workout_date >= DATE_SUB(CURDATE(), INTERVAL 7 DAY)'
    };

    db.query(queries.totalWorkouts, [req.userId], (err, totalResult) => {
        if (err) return res.status(500).json({ error: 'Stats error' });
        
        db.query(queries.totalVolume, [req.userId], (err, volumeResult) => {
            if (err) return res.status(500).json({ error: 'Stats error' });
            
            db.query(queries.weeklyCount, [req.userId], (err, weeklyResult) => {
                if (err) return res.status(500).json({ error: 'Stats error' });
                
                res.json({
                    totalWorkouts: totalResult[0]?.total || 0,
                    totalVolume: volumeResult[0]?.volume || 0,
                    weeklyWorkouts: weeklyResult[0]?.count || 0
                });
            });
        });
    });
});

// ============ START SERVER ============
const PORT = process.env.PORT || 5000;
app.listen(PORT, '0.0.0.0', () => {
    console.log(`🚀 Server running on http://localhost:${PORT}`);
    console.log(`📡 API available at http://localhost:${PORT}/api`);
    console.log(`📋 Available endpoints:`);
    console.log(`   POST   /api/register`);
    console.log(`   POST   /api/login`);
    console.log(`   GET    /api/workouts`);
    console.log(`   POST   /api/workouts`);
    console.log(`   PUT    /api/workouts/:id`);
    console.log(`   DELETE /api/workouts/:id`);
    console.log(`   GET    /api/stats`);
});