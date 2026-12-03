const path = require("path");
const express = require("express");
const pool = require("./db");
const session = require("express-session");
const PgSession = require("connect-pg-simple")(session);
const argon2 = require("argon2");
const { OAuth2Client } = require("google-auth-library");
const helmet = require("helmet");
const { rateLimit } = require("express-rate-limit");
const googleClient = new OAuth2Client(process.env.GOOGLE_CLIENT_ID);
const app = express();

if (process.env.NODE_ENV === "production") {
    app.set("trust proxy", 1);
}

const PORT = process.env.PORT || 3000;

app.use(helmet({
    contentSecurityPolicy: false,
    crossOriginOpenerPolicy: {
        policy: "same-origin-allow-popups"
    }
}));

app.use(express.json({ limit: "100kb" }));

app.use("/api", (req, res, next) => {
    const protectedMethods = ["POST", "PUT", "PATCH", "DELETE"];

    if (!protectedMethods.includes(req.method)) {
        return next();
    }

    const allowedOrigin = process.env.APP_ORIGIN;
    const requestOrigin = req.get("origin");

    if (!allowedOrigin || requestOrigin !== allowedOrigin) {
        return res.status(403).json({
            error: "Unauthorized request origin"
        });
    }

    next();
});

const authLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 30,
    standardHeaders: true,
    legacyHeaders: false,
    message: {
        error: "Too many authentication requests. Try again later."
    }
});

app.use("/api/auth/login", authLimiter);
app.use("/api/auth/register", authLimiter);
app.use("/api/auth/google", authLimiter);
app.use(express.static(path.join(__dirname, "public")));
app.use("/frontend", express.static(
  path.join(__dirname, "../frontend")
));

app.use(session({
  store: new PgSession({
    pool: pool,
    tableName: "user_sessions",
    createTableIfMissing: true
  }),
  name: "application_tracker.sid",
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    maxAge: 1000 * 60 * 60 * 24
  }
}));

app.get("/api/test", (req, res) => {
  res.json({
    message: "Backend is working!"
  });
});

app.post("/api/auth/register", async (req, res) => {
  try {
    const { name, email, password } = req.body;

    if (
      typeof name !== "string" ||
      typeof email !== "string" ||
      typeof password !== "string" ||
      !name.trim() ||
      !email.trim()
    ) {
      return res.status(400).json({
        error: "Name, email, and password are required"
      });
    }

    const cleanName = name.trim();
    const cleanEmail = email.trim().toLowerCase();

    if (
      cleanName.length > 100 ||
      cleanEmail.length > 255 ||
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)
    ) {
      return res.status(400).json({
        error: "Invalid name or email"
      });
    }

    if (password.length < 12 || password.length > 128) {
      return res.status(400).json({
        error: "Password must be 12–128 characters"
      });
    }

    // Hash the password
    const passwordHash = await argon2.hash(password, {
      type: argon2.argon2id
    });

    // Save student to PostgreSQL
    const result = await pool.query(
      `INSERT INTO students
       (name, email, password_hash)
       VALUES ($1, $2, $3)
       RETURNING id, name, email`,
      [cleanName, cleanEmail, passwordHash]
    );

    res.status(201).json({
      message: "Student registered successfully",
      student: result.rows[0]
    });

  } catch (error) {
    if (error.code === "23505") {
      return res.status(409).json({
        error: "Email already registered"
      });
    }

    console.error("Registration error:", error.message);

    res.status(500).json({
      error: "Registration failed"
    });
  }
});


app.post("/api/auth/google", async (req, res) => {
  try {
    const { credential } = req.body || {};

    if (typeof credential !== "string" || !credential) {
      return res.status(400).json({
        error: "Google credential is required"
      });
    }

    const ticket = await googleClient.verifyIdToken({
      idToken: credential,
      audience: process.env.GOOGLE_CLIENT_ID
    });

    const payload = ticket.getPayload();

    if (!payload?.sub || !payload.email || !payload.email_verified) {
      return res.status(401).json({
        error: "Google account could not be verified"
      });
    }

    const googleId = payload.sub;
    const email = payload.email.toLowerCase();
    const name = (payload.name || email).slice(0, 100);

    let result = await pool.query(
      `SELECT id, name, email, registration_completed
       FROM students
       WHERE google_id = $1`,
      [googleId]
    );

    let student = result.rows[0];

    if (!student) {
      const existing = await pool.query(
        "SELECT id FROM students WHERE email = $1",
        [email]
      );

      if (existing.rows.length > 0) {
        return res.status(409).json({
          error: "An account already uses this email. Account linking is required."
        });
      }

      result = await pool.query(
        `INSERT INTO students (name, email, google_id, registration_completed)
         VALUES ($1, $2, $3, FALSE)
         ON CONFLICT (email) DO NOTHING
         RETURNING id, name, email, registration_completed`,
        [name, email, googleId]
      );

      student = result.rows[0];

      if (!student) {
        return res.status(409).json({
          error: "An account already uses this email."
        });
      }
    }

    req.session.regenerate((error) => {
      if (error) {
        return res.status(500).json({
          error: "Google login failed"
        });
      }

      req.session.studentId = student.id;

      req.session.save((error) => {
        if (error) {
          return res.status(500).json({
            error: "Google login failed"
          });
        }

        res.json({
          message: "Google login successful",
          student,
          registrationCompleted: student.registration_completed
        });
      });
    });

  } catch (error) {
    console.error("Google authentication error:", {
        name: error.name,
        message: error.message,
        code: error.code,
        cause: error.cause?.code,
        errors: error.errors?.map(e => ({
            code: e.code,
            message: e.message
        }))
    });

    res.status(401).json({
      error: "Google authentication failed"
    });
  }
});


app.post("/api/auth/login", async (req, res) => {
  try {
    const { email, password } = req.body || {};

    if (
        typeof email !== "string" ||
        typeof password !== "string" ||
        !email.trim() ||
        !password ||
        email.length > 255 ||
        password.length > 128
    ) {
        return res.status(400).json({
            error: "Invalid email or password"
        });
    }

    const result = await pool.query(
      "SELECT id, name, email, password_hash FROM students WHERE email = $1",
      [email.trim().toLowerCase()]
    );

    const student = result.rows[0];

    if (
      !student ||
      !student.password_hash ||
      !(await argon2.verify(student.password_hash, password))
    ) {
      return res.status(401).json({
          error: "Invalid email or password"
     });
    }

    req.session.regenerate((error) => {
      if (error) {
        return res.status(500).json({ error: "Login failed" });
      }

      req.session.studentId = student.id;

      req.session.save((error) => {
        if (error) {
          return res.status(500).json({ error: "Login failed" });
        }

        res.json({
          message: "Login successful",
          student: {
            id: student.id,
            name: student.name,
            email: student.email
          }
        });
      });
    });
  } catch (error) {
    console.error("Login error:", error);
    res.status(500).json({ error: "Login failed" });
  }
});

app.get("/api/auth/me", async (req, res) => {
  if (!req.session.studentId) {
    return res.status(401).json({
      error: "Not logged in"
    });
  }

  try {
    const result = await pool.query(
      "SELECT id, name, email FROM students WHERE id = $1",
      [req.session.studentId]
    );

    if (result.rows.length === 0) {
      return res.status(401).json({
        error: "Student not found"
      });
    }

    res.json({
      student: result.rows[0]
    });

  } catch (error) {
    console.error(error);
    res.status(500).json({
      error: "Could not retrieve student"
    });
  }
});

app.post("/api/auth/logout", (req, res) => {
  req.session.destroy((error) => {
    if (error) {
      console.error("Logout error:", error);
      return res.status(500).json({
        error: "Logout failed"
      });
    }

    res.clearCookie("application_tracker.sid");

    res.json({
      message: "Logged out successfully"
    });
  });
});

function requireLogin(req, res, next) {
  if (!req.session.studentId) {
    return res.status(401).json({
      error: "You must be logged in"
    });
  }

  next();
}

app.get("/api/profile", requireLogin, async (req, res) => {
    try {
        const result = await pool.query(
            `SELECT id, name, email, phone, username,
                    school, major, year, grad, site, bio
             FROM students
             WHERE id = $1`,
            [req.session.studentId]
        );

        if (result.rows.length === 0) {
            return res.status(404).json({
                error: "Student not found"
            });
        }

        res.set("Cache-Control", "no-store");

        res.json({
            profile: result.rows[0]
        });

    } catch (error) {
        console.error("Get profile error:", error.message);

        res.status(500).json({
            error: "Failed to retrieve profile"
        });
    }
});

app.put("/api/profile", requireLogin, async (req, res) => {
    try {
        const fields = {
            name: 100,
            phone: 30,
            username: 50,
            school: 150,
            major: 150,
            year: 30,
            grad: 7,
            site: 500,
            bio: 2000
        };

        const profile = {};

        for (const [field, maxLength] of Object.entries(fields)) {
            const value = req.body?.[field];

            if (typeof value !== "string") {
                return res.status(400).json({
                    error: `Invalid or missing ${field}`
                });
            }

            profile[field] = value.trim();

            if (profile[field].length > maxLength) {
                return res.status(400).json({
                    error: `${field} must be ${maxLength} characters or fewer`
                });
            }
        }

        if (!profile.name) {
            return res.status(400).json({
                error: "Full name is required"
            });
        }

        const allowedYears = [
            "",
            "Freshman",
            "Sophomore",
            "Junior",
            "Senior",
            "Graduate"
        ];

        if (!allowedYears.includes(profile.year)) {
            return res.status(400).json({
                error: "Invalid academic year"
            });
        }

        if (
            profile.grad &&
            !/^\d{4}-(0[1-9]|1[0-2])$/.test(profile.grad)
        ) {
            return res.status(400).json({
                error: "Graduation must use YYYY-MM format"
            });
        }

        if (profile.site) {
            try {
                const url = new URL(profile.site);

                if (!["http:", "https:"].includes(url.protocol)) {
                    throw new Error("Invalid protocol");
                }
            } catch {
                return res.status(400).json({
                    error: "Please enter a valid website URL"
                });
            }
        }

        const result = await pool.query(
            `UPDATE students
             SET name = $1,
                 phone = $2,
                 username = $3,
                 school = $4,
                 major = $5,
                 year = $6,
                 grad = $7,
                 site = $8,
                 bio = $9
             WHERE id = $10
             RETURNING id, name, email, phone, username,
                       school, major, year, grad, site, bio`,
            [
                profile.name,
                profile.phone || null,
                profile.username || null,
                profile.school || null,
                profile.major || null,
                profile.year || null,
                profile.grad || null,
                profile.site || null,
                profile.bio || null,
                req.session.studentId
            ]
        );

        if (result.rows.length === 0) {
            return res.status(404).json({
                error: "Student not found"
            });
        }

        res.set("Cache-Control", "no-store");

        res.json({
            message: "Profile updated successfully",
            profile: result.rows[0]
        });

    } catch (error) {
        console.error("Update profile error:", error.message);

        res.status(500).json({
            error: "Failed to update profile"
        });
    }
});

app.get("/api/job-types", requireLogin, async (req, res) => {
    try {
        const result = await pool.query(
            "SELECT job_types FROM students WHERE id = $1",
            [req.session.studentId]
        );

        if (result.rows.length === 0) {
            return res.status(404).json({
                error: "Student not found"
            });
        }

        res.set("Cache-Control", "no-store");

        res.json({
            jobTypes: result.rows[0].job_types
        });

    } catch (error) {
        console.error("Get job types error:", error.message);

        res.status(500).json({
            error: "Failed to retrieve job types"
        });
    }
});

app.put("/api/job-types", requireLogin, async (req, res) => {
    try {
        const { jobTypes } = req.body || {};

        const allowedTypes = [
            "Internship",
            "Part-time",
            "Full-time (entry level)",
            "Co-op",
            "Research",
            "Remote"
        ];

        if (
            !Array.isArray(jobTypes) ||
            jobTypes.length > allowedTypes.length ||
            !jobTypes.every(type => allowedTypes.includes(type))
        ) {
            return res.status(400).json({
                error: "Invalid job types"
            });
        }

        const uniqueTypes = [...new Set(jobTypes)];

        const result = await pool.query(
            `UPDATE students
             SET job_types = $1
             WHERE id = $2
             RETURNING job_types`,
            [uniqueTypes, req.session.studentId]
        );

        if (result.rows.length === 0) {
            return res.status(404).json({
                error: "Student not found"
            });
        }

        res.json({
            message: "Job types saved successfully",
            jobTypes: result.rows[0].job_types
        });

    } catch (error) {
        console.error("Update job types error:", error.message);

        res.status(500).json({
            error: "Failed to save job types"
        });
    }
});

app.get("/api/settings", requireLogin, async (req, res) => {
    try {
        const result = await pool.query(
            `SELECT popup, followup, deadline, events,
                    remind, weekly,
                    follow_days AS "followDays",
                    deadline_days AS "deadlineDays"
             FROM student_settings
             WHERE student_id = $1`,
            [req.session.studentId]
        );

        const defaults = {
            popup: true,
            followup: true,
            deadline: true,
            events: true,
            remind: false,
            weekly: false,
            followDays: 7,
            deadlineDays: 7
        };

        res.set("Cache-Control", "no-store");

        res.json({
            settings: result.rows[0] || defaults
        });

    } catch (error) {
        console.error("Get settings error:", error.message);

        res.status(500).json({
            error: "Failed to retrieve settings"
        });
    }
});

app.put("/api/settings", requireLogin, async (req, res) => {

    const {
        popup,
        followup,
        deadline,
        events,
        remind,
        weekly,
        followDays,
        deadlineDays
    } = req.body || {};

    const preferences = [
        popup,
        followup,
        deadline,
        events,
        remind,
        weekly
    ];

    if (!preferences.every(value => typeof value === "boolean")) {
        return res.status(400).json({
            error: "Invalid reminder preferences"
        });
    }

    if (
        !Number.isInteger(followDays) ||
        !Number.isInteger(deadlineDays) ||
        followDays < 1 || followDays > 30 ||
        deadlineDays < 1 || deadlineDays > 30
    ) {
        return res.status(400).json({
            error: "Days must be integers between 1 and 30"
        });
    }

    let client;

    try {

        client = await pool.connect();

        await client.query("BEGIN");

        const result = await client.query(
            `INSERT INTO student_settings (
                student_id,
                popup,
                followup,
                deadline,
                events,
                remind,
                weekly,
                follow_days,
                deadline_days
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)

            ON CONFLICT (student_id)
            DO UPDATE SET
                popup = EXCLUDED.popup,
                followup = EXCLUDED.followup,
                deadline = EXCLUDED.deadline,
                events = EXCLUDED.events,
                remind = EXCLUDED.remind,
                weekly = EXCLUDED.weekly,
                follow_days = EXCLUDED.follow_days,
                deadline_days = EXCLUDED.deadline_days

            RETURNING popup, followup, deadline, events,
                      remind, weekly,
                      follow_days AS "followDays",
                      deadline_days AS "deadlineDays"`,
            [
                req.session.studentId,
                popup,
                followup,
                deadline,
                events,
                remind,
                weekly,
                followDays,
                deadlineDays
            ]
        );

        // Recalculate existing automatic follow-up dates.

        const updatedApplications = await client.query(
            `UPDATE applications
             SET follow_up_date = applied_at + $2::integer
             WHERE student_id = $1
               AND status IN ('Applied', 'Interview')
               AND applied_at IS NOT NULL
               AND follow_up_override = FALSE
               AND follow_up_date IS DISTINCT FROM
                   (applied_at + $2::integer)`,
            [
                req.session.studentId,
                followDays
            ]
        );

        await client.query("COMMIT");

        res.json({
            message: "Settings saved successfully",
            settings: result.rows[0],
            updatedApplications: updatedApplications.rowCount
        });

    } catch (error) {

        if (client) {
            try {
                await client.query("ROLLBACK");
            } catch (rollbackError) {
                console.error("Rollback error:", rollbackError.message);
            }
        }

        console.error("Save settings error:", error.message);

        res.status(500).json({
            error: "Failed to save settings"
        });

    } finally {

        if (client) {
            client.release();
        }
    }
});

const passwordChangeLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 5,
    message: {
        error: "Too many password change attempts. Try again in 15 minutes."
    }
});

app.put(
    "/api/auth/change-password",
    requireLogin,
    passwordChangeLimiter,
    async (req, res) => {
        try {
            const { currentPassword, newPassword } = req.body || {};

            if (
                typeof currentPassword !== "string" ||
                typeof newPassword !== "string" ||
                !currentPassword ||
                currentPassword.length > 128
            ) {
                return res.status(400).json({
                    error: "Invalid password"
                });
            }

            if (
                newPassword.length < 12 ||
                newPassword.length > 128
            ) {
                return res.status(400).json({
                    error: "New password must be between 12 and 128 characters"
                });
            }

            if (currentPassword === newPassword) {
                return res.status(400).json({
                    error: "New password must be different from your current password"
                });
            }

            const result = await pool.query(
                "SELECT password_hash FROM students WHERE id = $1",
                [req.session.studentId]
            );

            const student = result.rows[0];

            if (!student) {
                return res.status(404).json({
                    error: "Student not found"
                });
            }

            if (!student.password_hash) {
                return res.status(400).json({
                    error: "This account uses external sign-in. Manage your password through your sign-in provider."
                });
            }

            const validPassword = await argon2.verify(
                student.password_hash,
                currentPassword
            );

            if (!validPassword) {
                return res.status(403).json({
                    error: "Current password is incorrect"
                });
            }

            const newHash = await argon2.hash(newPassword, {
                type: argon2.argon2id
            });

            const updated = await pool.query(
                `UPDATE students
                 SET password_hash = $1
                 WHERE id = $2 AND password_hash = $3`,
                [
                    newHash,
                    req.session.studentId,
                    student.password_hash
                ]
            );

            if (updated.rowCount !== 1) {
                return res.status(409).json({
                    error: "Password has changed. Please try again."
                });
            }

            res.json({
                message: "Password changed successfully"
            });

        } catch (error) {
            console.error("Password change error:", error.message);

            res.status(500).json({
                error: "Failed to change password"
            });
        }
    }
);

/* ----- Calendar Events ----- */

app.get("/api/events", requireLogin, async (req, res) => {
    try {
        const result = await pool.query(
            `SELECT id, title, type,
                    TO_CHAR(event_date, 'YYYY-MM-DD') AS date,
                    TO_CHAR(event_time, 'HH24:MI') AS time,
                    created_at
             FROM events
             WHERE student_id = $1
             ORDER BY event_date, event_time`,
            [req.session.studentId]
        );

        res.set("Cache-Control", "no-store");

        res.json({
            events: result.rows
        });

    } catch (error) {
        console.error("Get events error:", error.message);

        res.status(500).json({
            error: "Failed to retrieve events"
        });
    }
});

/* ----- Event validation ----- */

function validateEvent(body) {
    const { title, type, date, time } = body || {};

    const allowedTypes = [
        "Interview",
        "Deadline",
        "Follow-up",
        "Career Fair",
        "Other"
    ];

    if (
        typeof title !== "string" ||
        !title.trim() ||
        title.trim().length > 200
    ) {
        return "Event title must be between 1 and 200 characters";
    }

    if (!allowedTypes.includes(type)) {
        return "Invalid event type";
    }

    if (
        typeof date !== "string" ||
        !/^\d{4}-\d{2}-\d{2}$/.test(date)
    ) {
        return "Invalid event date";
    }

    const parsedDate = new Date(date + "T00:00:00Z");

    if (
        date.startsWith("0000-") ||
        Number.isNaN(parsedDate.getTime()) ||
        parsedDate.toISOString().slice(0, 10) !== date
    ) {
        return "Invalid event date";
    }

    if (
        time !== undefined &&
        time !== null &&
        time !== "" &&
        (
            typeof time !== "string" ||
            !/^([01]\d|2[0-3]):[0-5]\d$/.test(time)
        )
    ) {
        return "Invalid event time";
    }

    return null;
}

/* ----- Edit event ----- */

app.put("/api/events/:id", requireLogin, async (req, res) => {
    try {
        const { id } = req.params;

        if (!/^[1-9]\d{0,18}$/.test(id) ||
            BigInt(id) > 9223372036854775807n) {
            return res.status(400).json({
                error: "Invalid event ID"
            });
        }

        const validationError = validateEvent(req.body);

        if (validationError) {
            return res.status(400).json({
                error: validationError
            });
        }

        const { title, type, date, time } = req.body;

        const result = await pool.query(
            `UPDATE events
             SET title = $1,
                 type = $2,
                 event_date = $3,
                 event_time = $4
             WHERE id = $5 AND student_id = $6
             RETURNING id, title, type,
                 TO_CHAR(event_date, 'YYYY-MM-DD') AS date,
                 TO_CHAR(event_time, 'HH24:MI') AS time,
                 created_at`,
            [
                title.trim(),
                type,
                date,
                time || null,
                id,
                req.session.studentId
            ]
        );

        if (result.rows.length === 0) {
            return res.status(404).json({
                error: "Event not found"
            });
        }

        res.json({
            message: "Event updated successfully",
            event: result.rows[0]
        });

    } catch (error) {
        console.error("Edit event error:", error.message);

        res.status(500).json({
            error: "Failed to update event"
        });
    }
});

/* ----- Delete event ----- */

app.delete("/api/events/:id", requireLogin, async (req, res) => {
    try {
        const { id } = req.params;

        if (!/^[1-9]\d{0,18}$/.test(id) ||
            BigInt(id) > 9223372036854775807n) {
            return res.status(400).json({
                error: "Invalid event ID"
            });
        }

        const result = await pool.query(
            `DELETE FROM events
             WHERE id = $1 AND student_id = $2
             RETURNING id`,
            [id, req.session.studentId]
        );

        if (result.rows.length === 0) {
            return res.status(404).json({
                error: "Event not found"
            });
        }

        res.json({
            message: "Event deleted successfully"
        });

    } catch (error) {
        console.error("Delete event error:", error.message);

        res.status(500).json({
            error: "Failed to delete event"
        });
    }
});

/* ----- Add event ----- */

app.post("/api/events", requireLogin, async (req, res) => {
    try {
        const validationError = validateEvent(req.body);

        if (validationError) {
            return res.status(400).json({
                error: validationError
            });
        }

        const { title, type, date, time } = req.body;

        const result = await pool.query(
            `INSERT INTO events (
                student_id,
                title,
                type,
                event_date,
                event_time
            )
            VALUES ($1, $2, $3, $4, $5)
            RETURNING id, title, type,
                TO_CHAR(event_date, 'YYYY-MM-DD') AS date,
                TO_CHAR(event_time, 'HH24:MI') AS time,
                created_at`,
            [
                req.session.studentId,
                title.trim(),
                type,
                date,
                time || null
            ]
        );

        res.status(201).json({
            message: "Event added successfully",
            event: result.rows[0]
        });

    } catch (error) {
        console.error("Add event error:", error.message);

        res.status(500).json({
            error: "Failed to add event"
        });
    }
});

app.post("/api/applications", requireLogin, async (req, res) => {
  try {
    const { company, position, status, deadline } = req.body || {};

    if (
      typeof company !== "string" ||
      typeof position !== "string" ||
      !company.trim() ||
      !position.trim()
    ) {
      return res.status(400).json({
        error: "Company and position are required"
      });
    }

    const allowedStatuses = [
      "Saved",
      "Applied",
      "Interview",
      "Offer",
      "Rejected"
    ];

    const applicationStatus = status ?? "Saved";

    if (!allowedStatuses.includes(applicationStatus)) {
      return res.status(400).json({
        error: "Invalid application status"
      });
    }

    if (company.trim().length > 150 || position.trim().length > 150) {
      return res.status(400).json({
        error: "Company and position must be 150 characters or fewer"
      });
    }

    if (
      deadline != null &&
      (typeof deadline !== "string" ||
       !/^\d{4}-\d{2}-\d{2}$/.test(deadline) ||
       Number.isNaN(Date.parse(deadline)) ||
       new Date(deadline).toISOString().slice(0, 10) !== deadline)
    ) {
      return res.status(400).json({
        error: "Deadline must be a valid date in YYYY-MM-DD format"
      });
    }

    const appliedAt = req.body.applied_at || null;

    if (
        appliedAt !== null &&
        (
            typeof appliedAt !== "string" ||
            !/^\d{4}-\d{2}-\d{2}$/.test(appliedAt) ||
            appliedAt.startsWith("0000-") ||
            Number.isNaN(Date.parse(appliedAt)) ||
            new Date(appliedAt).toISOString().slice(0, 10) !== appliedAt
        )
    ) {
        return res.status(400).json({
            error: "Invalid application submission date"
        });
    }

    const result = await pool.query(
        `INSERT INTO applications (
            student_id,
            company,
            position,
            status,
            deadline,
            applied_at,
            follow_up_date
        )
        VALUES (
        $1, $2, $3, $4::varchar, $5,
        $6::date,
        CASE
            WHEN $4::varchar IN ('Applied', 'Interview')
                THEN $6::date + COALESCE(
                    (SELECT follow_days
                    FROM student_settings
                    WHERE student_id = $1),
                    7
                )
                ELSE NULL
            END
        )
        RETURNING *`,
        [
            req.session.studentId,
            company.trim(),
            position.trim(),
            applicationStatus,
            deadline || null,
            applicationStatus === "Saved"
                ? null
                : appliedAt
        ]
    );

    res.status(201).json({
      message: "Application added successfully",
      application: result.rows[0]
    });

  } catch (error) {
    console.error("Add application error:", error);
    res.status(500).json({
      error: "Failed to add application"
    });
  }
});

app.get("/api/applications", requireLogin, async (req, res) => {
    try {
        const result = await pool.query(
            `SELECT
                id,
                company,
                position,
                status,
                TO_CHAR(applied_at, 'YYYY-MM-DD') AS applied_at,
                TO_CHAR(deadline, 'YYYY-MM-DD') AS deadline,
                TO_CHAR(follow_up_date, 'YYYY-MM-DD') AS follow_up_date,
                hide_applied_event,
                follow_up_override,
                created_at
            FROM applications
            WHERE student_id = $1
            ORDER BY created_at DESC`,
            [req.session.studentId]
        );

        res.json({
            message: "Applications retrieved successfully",
            applications: result.rows
        });

    } catch (error) {
        console.error("Get applications error:", error);

        res.status(500).json({
            error: "Failed to load applications"
        });
    }
});


app.put("/api/applications/:id", requireLogin, async (req, res) => {
  try {
    const { company, position, status, deadline } = req.body || {};
    const applicationId = req.params.id;

    if (!/^[1-9]\d*$/.test(applicationId)) {
      return res.status(400).json({
        error: "Invalid application ID"
      });
    }

    if (
      typeof company !== "string" ||
      typeof position !== "string" ||
      !company.trim() ||
      !position.trim() ||
      company.trim().length > 150 ||
      position.trim().length > 150
    ) {
      return res.status(400).json({
        error: "Valid company and position are required (maximum 150 characters)"
      });
    }

    const allowedStatuses = [
      "Saved", "Applied", "Interview", "Offer", "Rejected"
    ];

    if (!allowedStatuses.includes(status)) {
      return res.status(400).json({
        error: "Invalid application status"
      });
    }

    if (
      deadline != null &&
      (
        typeof deadline !== "string" ||
        !/^\d{4}-\d{2}-\d{2}$/.test(deadline) ||
        Number.isNaN(Date.parse(deadline)) ||
        new Date(deadline).toISOString().slice(0, 10) !== deadline
      )
    ) {
      return res.status(400).json({
        error: "Deadline must be a valid YYYY-MM-DD date"
      });
    }

    const appliedAt = req.body.applied_at ?? null;

    if (
        appliedAt !== null &&
        (
            typeof appliedAt !== "string" ||
            !/^\d{4}-\d{2}-\d{2}$/.test(appliedAt) ||
            appliedAt.startsWith("0000-") ||
            Number.isNaN(Date.parse(appliedAt)) ||
            new Date(appliedAt).toISOString().slice(0, 10) !== appliedAt
        )
    ) {
        return res.status(400).json({
            error: "Invalid application submission date"
        });
    }
    
    const result = await pool.query(
      `UPDATE applications
      SET company = $1,
          position = $2,
          status = $3::varchar,
          deadline = $4,

          applied_at = CASE
              WHEN $3::varchar = 'Saved' THEN NULL
              ELSE $7::date
          END,

          hide_applied_event = CASE
              WHEN $3::varchar = 'Saved'
                    OR applied_at IS DISTINCT FROM $7::date
              THEN FALSE
              ELSE hide_applied_event
          END,

          follow_up_override = CASE
              WHEN $3::varchar NOT IN ('Applied', 'Interview')
                    OR status NOT IN ('Applied', 'Interview')
                    OR applied_at IS DISTINCT FROM $7::date
              THEN FALSE
              ELSE follow_up_override
          END,

          follow_up_date = CASE
              WHEN $3::varchar NOT IN ('Applied', 'Interview')
              THEN NULL

              WHEN follow_up_override = TRUE
                    AND status IN ('Applied', 'Interview')
                    AND applied_at IS NOT DISTINCT FROM $7::date
              THEN follow_up_date

              ELSE $7::date + COALESCE(
                  (SELECT follow_days
                    FROM student_settings
                    WHERE student_id = $6),
                  7
              )
          END

      WHERE id = $5 AND student_id = $6
      RETURNING *`,
      [
          company.trim(),
          position.trim(),
          status,
          deadline || null,
          applicationId,
          req.session.studentId,
          appliedAt
      ]
  );

    if (result.rows.length === 0) {
      return res.status(404).json({
        error: "Application not found"
      });
    }

    res.json({
      message: "Application updated successfully",
      application: result.rows[0]
    });

  } catch (error) {
    console.error("Update application error:", error);
    res.status(500).json({
      error: "Failed to update application"
    });
  }
});

/* ----- Manage automatic calendar events ----- */

app.patch(
    "/api/applications/:id/schedule",
    requireLogin,
    async (req, res) => {

        try {

            const { id } = req.params;
            const { field, date } = req.body || {};

            if (
                !/^[1-9]\d{0,18}$/.test(id) ||
                BigInt(id) > 9223372036854775807n
            ) {
                return res.status(400).json({
                    error: "Invalid application ID"
                });
            }

            const allowedFields = [
                "applied_at",
                "deadline",
                "follow_up_date"
            ];

            if (!allowedFields.includes(field)) {
                return res.status(400).json({
                    error: "Invalid calendar event type"
                });
            }

            if (date !== null) {

                if (
                    typeof date !== "string" ||
                    !/^\d{4}-\d{2}-\d{2}$/.test(date) ||
                    date.startsWith("0000-") ||
                    Number.isNaN(Date.parse(date)) ||
                    new Date(date).toISOString().slice(0, 10) !== date
                ) {
                    return res.status(400).json({
                        error: "Invalid event date"
                    });
                }
            }

            const studentId = req.session.studentId;

            let result;

            /* ----- Date Applied ----- */

            if (field === "applied_at") {

                if (date === null) {

                    // Hide the calendar event without
                    // deleting the original submission date.

                    result = await pool.query(
                        `UPDATE applications
                         SET hide_applied_event = TRUE
                         WHERE id = $1
                           AND student_id = $2
                           AND status <> 'Saved'
                           AND applied_at IS NOT NULL
                         RETURNING id`,
                        [id, studentId]
                    );

                } else {

                    result = await pool.query(
                        `UPDATE applications
                         SET applied_at = $3::date,
                             hide_applied_event = FALSE,

                             follow_up_date = CASE
                                 WHEN status NOT IN (
                                     'Applied', 'Interview'
                                 )
                                 THEN NULL

                                 WHEN follow_up_override = TRUE
                                 THEN follow_up_date

                                 ELSE $3::date + COALESCE(
                                     (SELECT follow_days
                                      FROM student_settings
                                      WHERE student_id = $2),
                                     7
                                 )
                             END

                         WHERE id = $1
                           AND student_id = $2
                           AND status <> 'Saved'
                         RETURNING id`,
                        [id, studentId, date]
                    );
                }
            }

            /* ----- Deadline ----- */

            if (field === "deadline") {

                result = await pool.query(
                    `UPDATE applications
                     SET deadline = $3::date
                     WHERE id = $1
                       AND student_id = $2
                       AND status IN (
                           'Saved', 'Applied', 'Interview'
                       )
                     RETURNING id`,
                    [id, studentId, date]
                );
            }

            /* ----- Follow-up ----- */

            if (field === "follow_up_date") {

                result = await pool.query(
                    `UPDATE applications
                     SET follow_up_date = $3::date,
                         follow_up_override = TRUE
                     WHERE id = $1
                       AND student_id = $2
                       AND status IN ('Applied', 'Interview')
                     RETURNING id`,
                    [id, studentId, date]
                );
            }

            if (result.rowCount === 0) {

                return res.status(404).json({
                    error: "Application event not found"
                });
            }

            res.json({
                message: date === null
                    ? "Calendar event removed"
                    : "Calendar event updated"
            });

        } catch (error) {

            console.error(
                "Automatic event error:",
                error.message
            );

            res.status(500).json({
                error: "Failed to update calendar event"
            });
        }
    }
);

app.delete("/api/applications/:id", async (req, res) => {
  if (!req.session.studentId) {
    return res.status(401).json({ error: "Not authenticated" });
  }

  const id = req.params.id;

  if (!/^\d+$/.test(id)) {
    return res.status(400).json({ error: "Invalid application ID" });
  }

  try {
    const result = await pool.query(
      `DELETE FROM applications
       WHERE id = $1 AND student_id = $2
       RETURNING id`,
      [id, req.session.studentId]
    );

    if (result.rowCount === 0) {
      return res.status(404).json({
        error: "Application not found"
      });
    }

    res.json({ message: "Application deleted successfully" });

  } catch (error) {
    console.error("Delete application error:", error);
    res.status(500).json({ error: "Failed to delete application" });
  }
});

app.post("/api/auth/complete-registration", async (req, res) => {
  try {
    const studentId = req.session.studentId;

    if (!studentId) {
      return res.status(401).json({
        error: "You must sign in with Google first."
      });
    }

    const name = typeof req.body?.name === "string"
    ? req.body.name.trim()
    : "";

    if (!name || name.length > 150) {
      return res.status(400).json({
        error: "Please enter a valid full name."
      });
    }

    const result = await pool.query(
      `UPDATE students
       SET name = $1, registration_completed = TRUE
       WHERE id = $2 AND google_id IS NOT NULL
       RETURNING id, name, email, registration_completed`,
      [name, studentId]
    );

    if (result.rows.length === 0) {
      return res.status(403).json({
        error: "Google account not found."
      });
    }

    res.json({
      message: "Registration completed successfully!",
      student: result.rows[0]
    });
  } catch (error) {
    console.error("Registration completion error:", error);
    res.status(500).json({
      error: "Failed to complete registration."
    });
  }
});

/* =========================================
   Notification system
   ========================================= */

async function getStudentNotifications(studentId, today) {

    const result = await pool.query(
        `
        WITH preferences AS (
            SELECT
                COALESCE(s.followup, TRUE) AS followup,
                COALESCE(s.deadline, TRUE) AS deadline,
                COALESCE(s.events, TRUE) AS events,
                COALESCE(s.deadline_days, 7) AS alert_days
            FROM students u
            LEFT JOIN student_settings s
                ON s.student_id = u.id
            WHERE u.id = $1
        ),

        candidates AS (

            /* Application follow-ups */

            SELECT
                'application-followup-' || a.id ||
                    '-' || TO_CHAR(a.follow_up_date, 'YYYY-MM-DD')
                    AS notification_key,

                'Follow-up' AS type,

                a.company || ' - ' || a.position AS title,

                a.follow_up_date AS due_date,

                NULL::text AS event_time,

                a.id::text AS application_id,

                NULL::text AS event_id

            FROM applications a
            CROSS JOIN preferences p

            WHERE a.student_id = $1
                AND p.followup = TRUE
                AND a.status IN ('Applied', 'Interview')
                AND a.follow_up_date IS NOT NULL
                AND a.follow_up_date <=
                    $2::date + p.alert_days

            UNION ALL

            /* Application deadlines */

            SELECT
                'application-deadline-' || a.id ||
                    '-' || TO_CHAR(a.deadline, 'YYYY-MM-DD'),

                'Deadline',

                a.company || ' - ' || a.position,

                a.deadline,

                NULL::text,

                a.id::text,

                NULL::text

            FROM applications a
            CROSS JOIN preferences p

            WHERE a.student_id = $1
                AND p.deadline = TRUE
                AND a.status IN (
                    'Saved', 'Applied', 'Interview'
                )
                AND a.deadline IS NOT NULL
                AND a.deadline <=
                    $2::date + p.alert_days

            UNION ALL

            /* Manually scheduled calendar events */

            SELECT
                'event-' || e.id || '-' ||
                    e.type || '-' ||
                    TO_CHAR(e.event_date, 'YYYY-MM-DD') ||
                    '-' || COALESCE(
                        TO_CHAR(e.event_time, 'HH24:MI'),
                        'all-day'
                    ),

                e.type,

                e.title,

                e.event_date,

                TO_CHAR(e.event_time, 'HH24:MI'),

                NULL::text,

                e.id::text

            FROM events e
            CROSS JOIN preferences p

            WHERE e.student_id = $1

                AND e.event_date <=
                    $2::date + p.alert_days

                AND (
                    (e.type = 'Deadline'
                        AND p.deadline = TRUE)

                    OR

                    (e.type = 'Follow-up'
                        AND p.followup = TRUE)

                    OR

                    (e.type IN (
                        'Interview', 'Career Fair', 'Other'
                    )
                        AND p.events = TRUE
                        AND e.event_date >= $2::date)
                )
        )

        SELECT
            c.notification_key AS key,
            c.type,
            c.title,

            TO_CHAR(
                c.due_date,
                'YYYY-MM-DD'
            ) AS date,

            c.event_time AS time,
            c.application_id,
            c.event_id,

            (c.due_date - $2::date) AS days_until,

            (n.read_at IS NOT NULL) AS is_read,

            (n.dismissed_at IS NOT NULL) AS is_dismissed

        FROM candidates c

        LEFT JOIN notification_states n
            ON n.student_id = $1
            AND n.notification_key = c.notification_key

        WHERE n.dismissed_at IS NULL

        ORDER BY c.due_date ASC,
                 c.event_time ASC NULLS LAST,
                 c.notification_key ASC
        `,
        [studentId, today]
    );

    return result.rows;
}


/* ----- Validate notification date ----- */

function validNotificationDate(date) {

    return (
        typeof date === "string" &&
        /^\d{4}-\d{2}-\d{2}$/.test(date) &&
        !date.startsWith("0000-") &&
        !Number.isNaN(Date.parse(date)) &&
        new Date(date).toISOString().slice(0, 10) === date
    );
}


/* ----- Get notifications ----- */

app.get(
    "/api/notifications",
    requireLogin,
    async (req, res) => {

        try {

            const today = req.query.today;

            if (!validNotificationDate(today)) {
                return res.status(400).json({
                    error: "A valid current date is required"
                });
            }

            const notifications =
                await getStudentNotifications(
                    req.session.studentId,
                    today
                );

            const unreadCount = notifications.filter(
                notification => !notification.is_read
            ).length;

            res.set("Cache-Control", "no-store");

            res.json({
                notifications,
                unreadCount
            });

        } catch (error) {

            console.error(
                "Get notifications error:",
                error.message
            );

            res.status(500).json({
                error: "Failed to load notifications"
            });
        }
    }
);


/* ----- Mark notification as read or dismissed ----- */

app.patch(
    "/api/notifications",
    requireLogin,
    async (req, res) => {

        try {

            const { key, action, today } = req.body || {};

            if (
                typeof key !== "string" ||
                !key ||
                key.length > 150 ||
                !["read", "dismiss"].includes(action) ||
                !validNotificationDate(today)
            ) {
                return res.status(400).json({
                    error: "Invalid notification request"
                });
            }

            const studentId = req.session.studentId;

            const notifications =
                await getStudentNotifications(
                    studentId,
                    today
                );

            const exists = notifications.some(
                notification => notification.key === key
            );

            if (!exists) {
                return res.status(404).json({
                    error: "Notification not found"
                });
            }

            await pool.query(
                `
                INSERT INTO notification_states (
                    student_id,
                    notification_key,
                    read_at,
                    dismissed_at
                )

                VALUES (
                    $1,
                    $2,
                    NOW(),
                    CASE
                        WHEN $3::text = 'dismiss'
                        THEN NOW()
                        ELSE NULL
                    END
                )

                ON CONFLICT (
                    student_id,
                    notification_key
                )

                DO UPDATE SET

                    read_at = COALESCE(
                        notification_states.read_at,
                        NOW()
                    ),

                    dismissed_at = CASE
                        WHEN $3::text = 'dismiss'
                        THEN NOW()
                        ELSE notification_states.dismissed_at
                    END
                `,
                [studentId, key, action]
            );

            res.json({
                message: action === "dismiss"
                    ? "Notification dismissed"
                    : "Notification marked as read"
            });

        } catch (error) {

            console.error(
                "Update notification error:",
                error.message
            );

            res.status(500).json({
                error: "Failed to update notification"
            });
        }
    }
);


/* ----- Mark all notifications as read ----- */

app.post(
    "/api/notifications/read-all",
    requireLogin,
    async (req, res) => {

        try {

            const { today } = req.body || {};

            if (!validNotificationDate(today)) {
                return res.status(400).json({
                    error: "Invalid current date"
                });
            }

            const studentId = req.session.studentId;

            const notifications =
                await getStudentNotifications(
                    studentId,
                    today
                );

            const keys = notifications
                .filter(notification => !notification.is_read)
                .map(notification => notification.key);

            if (keys.length > 0) {

                await pool.query(
                    `
                    INSERT INTO notification_states (
                        student_id,
                        notification_key,
                        read_at
                    )

                    SELECT
                        $1,
                        notification_key,
                        NOW()

                    FROM UNNEST($2::text[])
                        AS items(notification_key)

                    ON CONFLICT (
                        student_id,
                        notification_key
                    )

                    DO UPDATE SET read_at = COALESCE(
                        notification_states.read_at,
                        NOW()
                    )
                    `,
                    [studentId, keys]
                );
            }

            res.json({
                message: "All notifications marked as read"
            });

        } catch (error) {

            console.error(
                "Read all notifications error:",
                error.message
            );

            res.status(500).json({
                error: "Failed to update notifications"
            });
        }
    }
);

// Start the server
app.listen(PORT, "0.0.0.0", () => {
    console.log(`Backend running on port ${PORT}`);
});
