
const express = require("express");
const cors = require("cors");
const { Pool } = require("pg");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
require("dotenv").config();

const app = express();

app.use(cors());
app.use(express.json());

// ==========================================
// DATABASE CONNECTION - LOCAL + NEON
// ==========================================

const isNeon = (process.env.DB_HOST || "").includes("neon.tech");

const pool = new Pool({
    host: process.env.DB_HOST,
    port: Number(process.env.DB_PORT) || 5432,
    database: process.env.DB_NAME,
    user: process.env.DB_USER,
    password: process.env.DB_PASSWORD,
    ssl: isNeon ? { rejectUnauthorized: true } : false
});

// ==========================================
// HOME
// ==========================================

app.get("/", (req, res) => {
    res.send("Welcome to Utsav Darshan Backend!");
});

// ==========================================
// DATABASE TEST
// ==========================================

app.get("/api/db-test", async (req, res) => {
    try {
        const result = await pool.query(
            "SELECT current_database()"
        );

        res.json({
            message: "PostgreSQL connected successfully!",
            database: result.rows[0].current_database
        });

    } catch (error) {
        console.error("Database error:", error);

        res.status(500).json({
            message: "Database connection failed"
        });
    }
});

// ==========================================
// USER REGISTRATION
// ==========================================

app.post("/api/register", async (req, res) => {
    try {
        const { name, email, phone, password } = req.body;

        if (!name || !email || !password) {
            return res.status(400).json({
                message: "Please fill all required fields"
            });
        }

        const existingUser = await pool.query(
            "SELECT user_id FROM users WHERE email = $1",
            [email]
        );

        if (existingUser.rows.length > 0) {
            return res.status(409).json({
                message: "Email already registered"
            });
        }

        const hashedPassword = await bcrypt.hash(password, 10);

        await pool.query(
            `INSERT INTO users
             (full_name, email, phone, password_hash)
             VALUES ($1, $2, $3, $4)`,
            [
                name,
                email,
                phone || null,
                hashedPassword
            ]
        );

        res.status(201).json({
            message: "Registration successful!"
        });

    } catch (error) {
        console.error("Registration error:", error);

        res.status(500).json({
            message: "Registration failed"
        });
    }
});

// ==========================================
// USER LOGIN
// ==========================================

app.post("/api/login", async (req, res) => {
    try {
        const { email, password } = req.body;

        if (!email || !password) {
            return res.status(400).json({
                message: "Email and password are required"
            });
        }

        const result = await pool.query(
            "SELECT * FROM users WHERE email = $1",
            [email]
        );

        if (result.rows.length === 0) {
            return res.status(401).json({
                message: "User not found. Please register first."
            });
        }

        const user = result.rows[0];

        const validPassword = await bcrypt.compare(
            password,
            user.password_hash
        );

        if (!validPassword) {
            return res.status(401).json({
                message: "Incorrect password!"
            });
        }

        const token = jwt.sign(
            {
                user_id: user.user_id,
                role: user.role
            },
            process.env.JWT_SECRET,
            {
                expiresIn: "1d"
            }
        );

        res.json({
            message: "Login successful!",
            token: token,
            role: user.role
        });

    } catch (error) {
        console.error("Login error:", error);

        res.status(500).json({
            message: "Login failed"
        });
    }
});

// ==========================================
// VERIFY TOKEN
// ==========================================

function verifyToken(req, res, next) {
    const token = req.headers.authorization?.split(" ")[1];

    if (!token) {
        return res.status(401).json({
            message: "Please login first!"
        });
    }

    try {
        req.user = jwt.verify(
            token,
            process.env.JWT_SECRET
        );

        next();

    } catch (error) {
        return res.status(401).json({
            message: "Invalid or expired login. Please login again."
        });
    }
}

// ==========================================
// VERIFY ADMIN
// ==========================================

function verifyAdmin(req, res, next) {
    if (req.user.role !== "admin") {
        return res.status(403).json({
            message: "Access denied. Admin only."
        });
    }

    next();
}

// ==========================================
// SUBMIT EVENT
// ==========================================

app.post("/api/events", verifyToken, async (req, res) => {
    try {
        const {
            eventName,
            category,
            city,
            state,
            eventDate,
            location,
            description
        } = req.body;

        if (
            !eventName ||
            !category ||
            !city ||
            !state ||
            !eventDate ||
            !location ||
            !description
        ) {
            return res.status(400).json({
                message: "Please fill all required fields."
            });
        }

        const categoryResult = await pool.query(
            `SELECT category_id
             FROM categories
             WHERE category_name = $1`,
            [category]
        );

        if (categoryResult.rows.length === 0) {
            return res.status(400).json({
                message: "Invalid event category."
            });
        }

        await pool.query(
            `INSERT INTO events
             (
                event_name,
                city,
                state,
                location,
                category_id,
                start_date,
                description,
                submitted_by,
                status
             )
             VALUES
             ($1, $2, $3, $4, $5, $6, $7, $8, 'pending')`,
            [
                eventName,
                city,
                state,
                location,
                categoryResult.rows[0].category_id,
                eventDate,
                description,
                req.user.user_id
            ]
        );

        res.status(201).json({
            message:
                "Event submitted successfully! Waiting for admin approval."
        });

    } catch (error) {
        console.error("Event submission error:", error);

        res.status(500).json({
            message: "Could not submit event."
        });
    }
});

// ==========================================
// USER DASHBOARD
// ==========================================

app.get("/api/my-dashboard", verifyToken, async (req, res) => {
    try {
        const userResult = await pool.query(
            `SELECT full_name, email, role
             FROM users
             WHERE user_id = $1`,
            [req.user.user_id]
        );

        if (userResult.rows.length === 0) {
            return res.status(404).json({
                message: "User not found"
            });
        }

        const eventsResult = await pool.query(
            `SELECT
                event_id,
                event_name,
                city,
                start_date,
                status
             FROM events
             WHERE submitted_by = $1
             ORDER BY created_at DESC`,
            [req.user.user_id]
        );

        const events = eventsResult.rows;

        res.json({
            user: userResult.rows[0],
            events: events,
            total: events.length,
            approved: events.filter(
                e => e.status === "approved"
            ).length,
            pending: events.filter(
                e => e.status === "pending"
            ).length,
            rejected: events.filter(
                e => e.status === "rejected"
            ).length
        });

    } catch (error) {
        console.error("Dashboard error:", error);

        res.status(500).json({
            message: "Could not load dashboard"
        });
    }
});

// ==========================================
// ADMIN - GET PENDING EVENTS
// ==========================================

app.get(
    "/api/admin/events",
    verifyToken,
    verifyAdmin,
    async (req, res) => {
        try {
            const result = await pool.query(
                `SELECT
                    event_id,
                    event_name,
                    city,
                    state,
                    location,
                    start_date,
                    description,
                    status
                 FROM events
                 WHERE status = 'pending'
                 ORDER BY created_at DESC`
            );

            res.json(result.rows);

        } catch (error) {
            console.error("Admin events error:", error);

            res.status(500).json({
                message: "Failed to fetch events"
            });
        }
    }
);

// ==========================================
// ADMIN - APPROVE OR REJECT EVENT
// ==========================================

app.patch(
    "/api/admin/events/:id/status",
    verifyToken,
    verifyAdmin,
    async (req, res) => {
        try {
            const { status } = req.body;
            const eventId = req.params.id;

            if (!["approved", "rejected"].includes(status)) {
                return res.status(400).json({
                    message: "Invalid status"
                });
            }

            const result = await pool.query(
                `UPDATE events
                 SET status = $1
                 WHERE event_id = $2
                 RETURNING *`,
                [status, eventId]
            );

            if (result.rows.length === 0) {
                return res.status(404).json({
                    message: "Event not found"
                });
            }

            res.json({
                message: `Event ${status} successfully`,
                event: result.rows[0]
            });

        } catch (error) {
            console.error("Update status error:", error);

            res.status(500).json({
                message: "Failed to update event"
            });
        }
    }
);

// ==========================================
// PUBLIC - GET APPROVED EVENTS
// ==========================================

app.get("/api/events", async (req, res) => {
    try {
        const result = await pool.query(
            `SELECT
                e.event_id,
                e.event_name,
                e.city,
                e.state,
                e.location,
                e.start_date,
                e.description,
                e.image_path,
                c.category_name
             FROM events e
             LEFT JOIN categories c
                ON e.category_id = c.category_id
             WHERE e.status = 'approved'
             ORDER BY e.start_date ASC`
        );

        res.json(result.rows);

    } catch (error) {
        console.error("Public events error:", error);

        res.status(500).json({
            message: "Failed to fetch events"
        });
    }
});

// ==========================================
// START SERVER
// ==========================================

const PORT = process.env.PORT || 5000;

app.listen(PORT, "0.0.0.0", () => {
    console.log(
        `Utsav Darshan server running on port ${PORT}`
    );
});

const express = require("express");
const cors = require("cors");
const { Pool } = require("pg");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
require("dotenv").config();

const app = express();

app.use(cors());
app.use(express.json());

// ==========================================
// DATABASE CONNECTION - LOCAL + NEON
// ==========================================

const isNeon = (process.env.DB_HOST || "").includes("neon.tech");

const pool = new Pool({
    host: process.env.DB_HOST,
    port: Number(process.env.DB_PORT) || 5432,
    database: process.env.DB_NAME,
    user: process.env.DB_USER,
    password: process.env.DB_PASSWORD,
    ssl: isNeon ? { rejectUnauthorized: true } : false
});

// ==========================================
// HOME
// ==========================================

app.get("/", (req, res) => {
    res.send("Welcome to Utsav Darshan Backend!");
});

// ==========================================
// DATABASE TEST
// ==========================================

app.get("/api/db-test", async (req, res) => {
    try {
        const result = await pool.query(
            "SELECT current_database()"
        );

        res.json({
            message: "PostgreSQL connected successfully!",
            database: result.rows[0].current_database
        });

    } catch (error) {
        console.error("Database error:", error);

        res.status(500).json({
            message: "Database connection failed"
        });
    }
});

// ==========================================
// USER REGISTRATION
// ==========================================

app.post("/api/register", async (req, res) => {
    try {
        const { name, email, phone, password } = req.body;

        if (!name || !email || !password) {
            return res.status(400).json({
                message: "Please fill all required fields"
            });
        }

        const existingUser = await pool.query(
            "SELECT user_id FROM users WHERE email = $1",
            [email]
        );

        if (existingUser.rows.length > 0) {
            return res.status(409).json({
                message: "Email already registered"
            });
        }

        const hashedPassword = await bcrypt.hash(password, 10);

        await pool.query(
            `INSERT INTO users
             (full_name, email, phone, password_hash)
             VALUES ($1, $2, $3, $4)`,
            [
                name,
                email,
                phone || null,
                hashedPassword
            ]
        );

        res.status(201).json({
            message: "Registration successful!"
        });

    } catch (error) {
        console.error("Registration error:", error);

        res.status(500).json({
            message: "Registration failed"
        });
    }
});

// ==========================================
// USER LOGIN
// ==========================================

app.post("/api/login", async (req, res) => {
    try {
        const { email, password } = req.body;

        if (!email || !password) {
            return res.status(400).json({
                message: "Email and password are required"
            });
        }

        const result = await pool.query(
            "SELECT * FROM users WHERE email = $1",
            [email]
        );

        if (result.rows.length === 0) {
            return res.status(401).json({
                message: "User not found. Please register first."
            });
        }

        const user = result.rows[0];

        const validPassword = await bcrypt.compare(
            password,
            user.password_hash
        );

        if (!validPassword) {
            return res.status(401).json({
                message: "Incorrect password!"
            });
        }

        const token = jwt.sign(
            {
                user_id: user.user_id,
                role: user.role
            },
            process.env.JWT_SECRET,
            {
                expiresIn: "1d"
            }
        );

        res.json({
            message: "Login successful!",
            token: token,
            role: user.role
        });

    } catch (error) {
        console.error("Login error:", error);

        res.status(500).json({
            message: "Login failed"
        });
    }
});

// ==========================================
// VERIFY TOKEN
// ==========================================

function verifyToken(req, res, next) {
    const token = req.headers.authorization?.split(" ")[1];

    if (!token) {
        return res.status(401).json({
            message: "Please login first!"
        });
    }

    try {
        req.user = jwt.verify(
            token,
            process.env.JWT_SECRET
        );

        next();

    } catch (error) {
        return res.status(401).json({
            message: "Invalid or expired login. Please login again."
        });
    }
}

// ==========================================
// VERIFY ADMIN
// ==========================================

function verifyAdmin(req, res, next) {
    if (req.user.role !== "admin") {
        return res.status(403).json({
            message: "Access denied. Admin only."
        });
    }

    next();
}

// ==========================================
// SUBMIT EVENT
// ==========================================

app.post("/api/events", verifyToken, async (req, res) => {
    try {
        const {
            eventName,
            category,
            city,
            state,
            eventDate,
            location,
            description
        } = req.body;

        if (
            !eventName ||
            !category ||
            !city ||
            !state ||
            !eventDate ||
            !location ||
            !description
        ) {
            return res.status(400).json({
                message: "Please fill all required fields."
            });
        }

        const categoryResult = await pool.query(
            `SELECT category_id
             FROM categories
             WHERE category_name = $1`,
            [category]
        );

        if (categoryResult.rows.length === 0) {
            return res.status(400).json({
                message: "Invalid event category."
            });
        }

        await pool.query(
            `INSERT INTO events
             (
                event_name,
                city,
                state,
                location,
                category_id,
                start_date,
                description,
                submitted_by,
                status
             )
             VALUES
             ($1, $2, $3, $4, $5, $6, $7, $8, 'pending')`,
            [
                eventName,
                city,
                state,
                location,
                categoryResult.rows[0].category_id,
                eventDate,
                description,
                req.user.user_id
            ]
        );

        res.status(201).json({
            message:
                "Event submitted successfully! Waiting for admin approval."
        });

    } catch (error) {
        console.error("Event submission error:", error);

        res.status(500).json({
            message: "Could not submit event."
        });
    }
});

// ==========================================
// USER DASHBOARD
// ==========================================

app.get("/api/my-dashboard", verifyToken, async (req, res) => {
    try {
        const userResult = await pool.query(
            `SELECT full_name, email, role
             FROM users
             WHERE user_id = $1`,
            [req.user.user_id]
        );

        if (userResult.rows.length === 0) {
            return res.status(404).json({
                message: "User not found"
            });
        }

        const eventsResult = await pool.query(
            `SELECT
                event_id,
                event_name,
                city,
                start_date,
                status
             FROM events
             WHERE submitted_by = $1
             ORDER BY created_at DESC`,
            [req.user.user_id]
        );

        const events = eventsResult.rows;

        res.json({
            user: userResult.rows[0],
            events: events,
            total: events.length,
            approved: events.filter(
                e => e.status === "approved"
            ).length,
            pending: events.filter(
                e => e.status === "pending"
            ).length,
            rejected: events.filter(
                e => e.status === "rejected"
            ).length
        });

    } catch (error) {
        console.error("Dashboard error:", error);

        res.status(500).json({
            message: "Could not load dashboard"
        });
    }
});

// ==========================================
// ADMIN - GET PENDING EVENTS
// ==========================================

app.get(
    "/api/admin/events",
    verifyToken,
    verifyAdmin,
    async (req, res) => {
        try {
            const result = await pool.query(
                `SELECT
                    event_id,
                    event_name,
                    city,
                    state,
                    location,
                    start_date,
                    description,
                    status
                 FROM events
                 WHERE status = 'pending'
                 ORDER BY created_at DESC`
            );

            res.json(result.rows);

        } catch (error) {
            console.error("Admin events error:", error);

            res.status(500).json({
                message: "Failed to fetch events"
            });
        }
    }
);

// ==========================================
// ADMIN - APPROVE OR REJECT EVENT
// ==========================================

app.patch(
    "/api/admin/events/:id/status",
    verifyToken,
    verifyAdmin,
    async (req, res) => {
        try {
            const { status } = req.body;
            const eventId = req.params.id;

            if (!["approved", "rejected"].includes(status)) {
                return res.status(400).json({
                    message: "Invalid status"
                });
            }

            const result = await pool.query(
                `UPDATE events
                 SET status = $1
                 WHERE event_id = $2
                 RETURNING *`,
                [status, eventId]
            );

            if (result.rows.length === 0) {
                return res.status(404).json({
                    message: "Event not found"
                });
            }

            res.json({
                message: `Event ${status} successfully`,
                event: result.rows[0]
            });

        } catch (error) {
            console.error("Update status error:", error);

            res.status(500).json({
                message: "Failed to update event"
            });
        }
    }
);

// ==========================================
// PUBLIC - GET APPROVED EVENTS
// ==========================================

app.get("/api/events", async (req, res) => {
    try {
        const result = await pool.query(
            `SELECT
                e.event_id,
                e.event_name,
                e.city,
                e.state,
                e.location,
                e.start_date,
                e.description,
                e.image_path,
                c.category_name
             FROM events e
             LEFT JOIN categories c
                ON e.category_id = c.category_id
             WHERE e.status = 'approved'
             ORDER BY e.start_date ASC`
        );

        res.json(result.rows);

    } catch (error) {
        console.error("Public events error:", error);

        res.status(500).json({
            message: "Failed to fetch events"
        });
    }
});

// ==========================================
// START SERVER
// ==========================================

const PORT = process.env.PORT || 5000;

app.listen(PORT, "0.0.0.0", () => {
    console.log(
        `Utsav Darshan server running on port ${PORT}`
    );
});

const express = require("express");
const cors = require("cors");
const { Pool } = require("pg");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
require("dotenv").config();

const app = express();

app.use(cors());
app.use(express.json());

// ==========================================
// DATABASE CONNECTION - LOCAL + NEON
// ==========================================

const isNeon = (process.env.DB_HOST || "").includes("neon.tech");

const pool = new Pool({
    host: process.env.DB_HOST,
    port: Number(process.env.DB_PORT) || 5432,
    database: process.env.DB_NAME,
    user: process.env.DB_USER,
    password: process.env.DB_PASSWORD,
    ssl: isNeon ? { rejectUnauthorized: true } : false
});

// ==========================================
// HOME
// ==========================================

app.get("/", (req, res) => {
    res.send("Welcome to Utsav Darshan Backend!");
});

// ==========================================
// DATABASE TEST
// ==========================================

app.get("/api/db-test", async (req, res) => {
    try {
        const result = await pool.query(
            "SELECT current_database()"
        );

        res.json({
            message: "PostgreSQL connected successfully!",
            database: result.rows[0].current_database
        });

    } catch (error) {
        console.error("Database error:", error);

        res.status(500).json({
            message: "Database connection failed"
        });
    }
});

// ==========================================
// USER REGISTRATION
// ==========================================

app.post("/api/register", async (req, res) => {
    try {
        const { name, email, phone, password } = req.body;

        if (!name || !email || !password) {
            return res.status(400).json({
                message: "Please fill all required fields"
            });
        }

        const existingUser = await pool.query(
            "SELECT user_id FROM users WHERE email = $1",
            [email]
        );

        if (existingUser.rows.length > 0) {
            return res.status(409).json({
                message: "Email already registered"
            });
        }

        const hashedPassword = await bcrypt.hash(password, 10);

        await pool.query(
            `INSERT INTO users
             (full_name, email, phone, password_hash)
             VALUES ($1, $2, $3, $4)`,
            [
                name,
                email,
                phone || null,
                hashedPassword
            ]
        );

        res.status(201).json({
            message: "Registration successful!"
        });

    } catch (error) {
        console.error("Registration error:", error);

        res.status(500).json({
            message: "Registration failed"
        });
    }
});

// ==========================================
// USER LOGIN
// ==========================================

app.post("/api/login", async (req, res) => {
    try {
        const { email, password } = req.body;

        if (!email || !password) {
            return res.status(400).json({
                message: "Email and password are required"
            });
        }

        const result = await pool.query(
            "SELECT * FROM users WHERE email = $1",
            [email]
        );

        if (result.rows.length === 0) {
            return res.status(401).json({
                message: "User not found. Please register first."
            });
        }

        const user = result.rows[0];

        const validPassword = await bcrypt.compare(
            password,
            user.password_hash
        );

        if (!validPassword) {
            return res.status(401).json({
                message: "Incorrect password!"
            });
        }

        const token = jwt.sign(
            {
                user_id: user.user_id,
                role: user.role
            },
            process.env.JWT_SECRET,
            {
                expiresIn: "1d"
            }
        );

        res.json({
            message: "Login successful!",
            token: token,
            role: user.role
        });

    } catch (error) {
        console.error("Login error:", error);

        res.status(500).json({
            message: "Login failed"
        });
    }
});

// ==========================================
// VERIFY TOKEN
// ==========================================

function verifyToken(req, res, next) {
    const token = req.headers.authorization?.split(" ")[1];

    if (!token) {
        return res.status(401).json({
            message: "Please login first!"
        });
    }

    try {
        req.user = jwt.verify(
            token,
            process.env.JWT_SECRET
        );

        next();

    } catch (error) {
        return res.status(401).json({
            message: "Invalid or expired login. Please login again."
        });
    }
}

// ==========================================
// VERIFY ADMIN
// ==========================================

function verifyAdmin(req, res, next) {
    if (req.user.role !== "admin") {
        return res.status(403).json({
            message: "Access denied. Admin only."
        });
    }

    next();
}

// ==========================================
// SUBMIT EVENT
// ==========================================

app.post("/api/events", verifyToken, async (req, res) => {
    try {
        const {
            eventName,
            category,
            city,
            state,
            eventDate,
            location,
            description
        } = req.body;

        if (
            !eventName ||
            !category ||
            !city ||
            !state ||
            !eventDate ||
            !location ||
            !description
        ) {
            return res.status(400).json({
                message: "Please fill all required fields."
            });
        }

        const categoryResult = await pool.query(
            `SELECT category_id
             FROM categories
             WHERE category_name = $1`,
            [category]
        );

        if (categoryResult.rows.length === 0) {
            return res.status(400).json({
                message: "Invalid event category."
            });
        }

        await pool.query(
            `INSERT INTO events
             (
                event_name,
                city,
                state,
                location,
                category_id,
                start_date,
                description,
                submitted_by,
                status
             )
             VALUES
             ($1, $2, $3, $4, $5, $6, $7, $8, 'pending')`,
            [
                eventName,
                city,
                state,
                location,
                categoryResult.rows[0].category_id,
                eventDate,
                description,
                req.user.user_id
            ]
        );

        res.status(201).json({
            message:
                "Event submitted successfully! Waiting for admin approval."
        });

    } catch (error) {
        console.error("Event submission error:", error);

        res.status(500).json({
            message: "Could not submit event."
        });
    }
});

// ==========================================
// USER DASHBOARD
// ==========================================

app.get("/api/my-dashboard", verifyToken, async (req, res) => {
    try {
        const userResult = await pool.query(
            `SELECT full_name, email, role
             FROM users
             WHERE user_id = $1`,
            [req.user.user_id]
        );

        if (userResult.rows.length === 0) {
            return res.status(404).json({
                message: "User not found"
            });
        }

        const eventsResult = await pool.query(
            `SELECT
                event_id,
                event_name,
                city,
                start_date,
                status
             FROM events
             WHERE submitted_by = $1
             ORDER BY created_at DESC`,
            [req.user.user_id]
        );

        const events = eventsResult.rows;

        res.json({
            user: userResult.rows[0],
            events: events,
            total: events.length,
            approved: events.filter(
                e => e.status === "approved"
            ).length,
            pending: events.filter(
                e => e.status === "pending"
            ).length,
            rejected: events.filter(
                e => e.status === "rejected"
            ).length
        });

    } catch (error) {
        console.error("Dashboard error:", error);

        res.status(500).json({
            message: "Could not load dashboard"
        });
    }
});

// ==========================================
// ADMIN - GET PENDING EVENTS
// ==========================================

app.get(
    "/api/admin/events",
    verifyToken,
    verifyAdmin,
    async (req, res) => {
        try {
            const result = await pool.query(
                `SELECT
                    event_id,
                    event_name,
                    city,
                    state,
                    location,
                    start_date,
                    description,
                    status
                 FROM events
                 WHERE status = 'pending'
                 ORDER BY created_at DESC`
            );

            res.json(result.rows);

        } catch (error) {
            console.error("Admin events error:", error);

            res.status(500).json({
                message: "Failed to fetch events"
            });
        }
    }
);

// ==========================================
// ADMIN - APPROVE OR REJECT EVENT
// ==========================================

app.patch(
    "/api/admin/events/:id/status",
    verifyToken,
    verifyAdmin,
    async (req, res) => {
        try {
            const { status } = req.body;
            const eventId = req.params.id;

            if (!["approved", "rejected"].includes(status)) {
                return res.status(400).json({
                    message: "Invalid status"
                });
            }

            const result = await pool.query(
                `UPDATE events
                 SET status = $1
                 WHERE event_id = $2
                 RETURNING *`,
                [status, eventId]
            );

            if (result.rows.length === 0) {
                return res.status(404).json({
                    message: "Event not found"
                });
            }

            res.json({
                message: `Event ${status} successfully`,
                event: result.rows[0]
            });

        } catch (error) {
            console.error("Update status error:", error);

            res.status(500).json({
                message: "Failed to update event"
            });
        }
    }
);

// ==========================================
// PUBLIC - GET APPROVED EVENTS
// ==========================================

app.get("/api/events", async (req, res) => {
    try {
        const result = await pool.query(
            `SELECT
                e.event_id,
                e.event_name,
                e.city,
                e.state,
                e.location,
                e.start_date,
                e.description,
                e.image_path,
                c.category_name
             FROM events e
             LEFT JOIN categories c
                ON e.category_id = c.category_id
             WHERE e.status = 'approved'
             ORDER BY e.start_date ASC`
        );

        res.json(result.rows);

    } catch (error) {
        console.error("Public events error:", error);

        res.status(500).json({
            message: "Failed to fetch events"
        });
    }
});

// ==========================================
// START SERVER
// ==========================================

const PORT = process.env.PORT || 5000;

app.listen(PORT, "0.0.0.0", () => {
    console.log(
        `Utsav Darshan server running on port ${PORT}`
    );
});
