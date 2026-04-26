const express = require("express");
const mongoose = require("mongoose");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");

const app = express();
const PORT = 3000;
const JWT_SECRET = "smart_ums_secret_key_2024";

// ─── Middleware ───────────────────────────────────────────────
app.use(cors());
app.use(express.json());
app.use(express.static("../frontend"));

// ─── MongoDB Connection ───────────────────────────────────────
const MONGO_URI = "mongodb://localhost:27017/smart_ums";

mongoose
  .connect(MONGO_URI)
  .then(() => console.log("✅ MongoDB Connected"))
  .catch((err) => console.log("❌ MongoDB Error:", err.message));

// ─── Schemas ──────────────────────────────────────────────────
const userSchema = new mongoose.Schema({
  username: { type: String, required: true, unique: true, trim: true },
  email: { type: String, required: true, unique: true, lowercase: true },
  password: { type: String, required: true },
  role: { type: String, enum: ["user", "admin"], default: "user" },
  lastLogin: { type: Date, default: null },
  failedLoginAttempts: { type: Number, default: 0 },
  isLocked: { type: Boolean, default: false },
  lockUntil: { type: Date, default: null },
  passwordResetToken: { type: String, default: null },
  passwordResetExpires: { type: Date, default: null },
  createdAt: { type: Date, default: Date.now },
});

const activitySchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
  action: { type: String, required: true },
  details: { type: String, default: "" },
  timestamp: { type: Date, default: Date.now },
});

const User = mongoose.model("User", userSchema);
const Activity = mongoose.model("Activity", activitySchema);

// ─── Auth Middleware ──────────────────────────────────────────
const authMiddleware = (req, res, next) => {
  const token = req.headers["authorization"]?.split(" ")[1];
  if (!token) return res.status(401).json({ error: "No token provided" });
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.userId = decoded.userId;
    req.userRole = decoded.role;
    next();
  } catch {
    res.status(401).json({ error: "Invalid or expired token" });
  }
};

// ─── Admin Middleware ────────────────────────────────────────
const adminMiddleware = (req, res, next) => {
  if (req.userRole !== "admin") {
    return res.status(403).json({ error: "Admin access required" });
  }
  next();
};

// ─── Helper: Generate Reset Token ───────────────────────────
const generateResetToken = () => {
  return crypto.randomBytes(32).toString("hex");
};

// ─── Helper: Log Activity ─────────────────────────────────────
const logActivity = async (userId, action, details = "") => {
  try {
    await Activity.create({ userId, action, details });
  } catch (e) {
    /* silently fail */
  }
};

// ══════════════════════════════════════════════════════════════
//  MODULE 1 — REGISTER (Normal User)
// ══════════════════════════════════════════════════════════════
app.post("/register", async (req, res) => {
  try {
    const { username, email, password } = req.body;

    // Validation
    if (!username || !email || !password)
      return res.status(400).json({ error: "All fields are required" });

    if (username.length < 3)
      return res
        .status(400)
        .json({ error: "Username must be at least 3 characters" });

    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(email))
      return res.status(400).json({ error: "Invalid email format" });

    if (password.length < 8)
      return res
        .status(400)
        .json({ error: "Password must be at least 8 characters" });

    if (!/[A-Z]/.test(password))
      return res
        .status(400)
        .json({ error: "Password must contain at least one uppercase letter" });

    if (!/[0-9]/.test(password))
      return res
        .status(400)
        .json({ error: "Password must contain at least one number" });

    if (!/[!@#$%^&*(),.?":{}|<>]/.test(password))
      return res
        .status(400)
        .json({
          error: "Password must contain at least one special character",
        });

    // Check duplicates
    const existing = await User.findOne({ $or: [{ email }, { username }] });
    if (existing) {
      const field =
        existing.email === email.toLowerCase() ? "Email" : "Username";
      return res.status(409).json({ error: `${field} already registered` });
    }

    // Hash & save (role defaults to 'user')
    const hashedPassword = await bcrypt.hash(password, 12);
    const user = await User.create({
      username,
      email,
      password: hashedPassword,
      role: "user",
    });

    await logActivity(
      user._id,
      "REGISTER",
      `Account created with username: ${username}`,
    );

    res.status(201).json({ message: "Registration successful! Please login." });
  } catch (err) {
    res.status(500).json({ error: "Server error: " + err.message });
  }
});

// ══════════════════════════════════════════════════════════════
//  MODULE 2 — LOGIN (with Account Lockout Security)
// ══════════════════════════════════════════════════════════════
app.post("/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password)
      return res.status(400).json({ error: "Email and password are required" });

    const user = await User.findOne({ email: email.toLowerCase() });
    if (!user)
      return res
        .status(401)
        .json({ error: "No account found with this email" });

    // Check if account is locked
    if (user.isLocked && user.lockUntil && new Date() < user.lockUntil) {
      const remainingMins = Math.ceil((user.lockUntil - new Date()) / 60000);
      return res.status(423).json({
        error: `Account locked. Try again in ${remainingMins} minute(s)`,
        locked: true,
      });
    }

    // Unlock if lock time expired
    if (user.isLocked && user.lockUntil && new Date() >= user.lockUntil) {
      user.isLocked = false;
      user.lockUntil = null;
      user.failedLoginAttempts = 0;
      await user.save();
    }

    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) {
      user.failedLoginAttempts += 1;

      // Lock account after 5 failed attempts
      if (user.failedLoginAttempts >= 5) {
        user.isLocked = true;
        user.lockUntil = new Date(Date.now() + 30 * 60000); // 30 minutes
        await user.save();
        await logActivity(
          user._id,
          "LOGIN_FAILED",
          `Account locked after 5 failed attempts`,
        );
        return res.status(423).json({
          error:
            "Account locked due to too many failed login attempts. Try again in 30 minutes.",
          locked: true,
        });
      }

      await user.save();
      const remaining = 5 - user.failedLoginAttempts;
      await logActivity(
        user._id,
        "LOGIN_FAILED",
        `Failed attempt ${user.failedLoginAttempts}/5`,
      );
      return res
        .status(401)
        .json({
          error: `Incorrect password (${remaining} attempts remaining)`,
        });
    }

    // Successful login
    user.failedLoginAttempts = 0;
    user.isLocked = false;
    user.lockUntil = null;
    user.lastLogin = new Date();
    await user.save();

    const token = jwt.sign({ userId: user._id, role: user.role }, JWT_SECRET, {
      expiresIn: "24h",
    });

    await logActivity(user._id, "LOGIN", `Logged in successfully`);

    res.json({
      message: "Login successful",
      token,
      user: {
        id: user._id,
        username: user.username,
        email: user.email,
        role: user.role,
        lastLogin: user.lastLogin,
        createdAt: user.createdAt,
      },
    });
  } catch (err) {
    res.status(500).json({ error: "Server error: " + err.message });
  }
});

// ══════════════════════════════════════════════════════════════
//  MODULE 2B — FORGOT PASSWORD (Request Reset)
// ══════════════════════════════════════════════════════════════
app.post("/forgot-password", async (req, res) => {
  try {
    const { email } = req.body;

    if (!email) return res.status(400).json({ error: "Email is required" });

    const user = await User.findOne({ email: email.toLowerCase() });
    if (!user) {
      return res.json({
        message: "If email exists, a reset link has been sent.",
      });
    }

    const resetToken = generateResetToken();
    user.passwordResetToken = resetToken;
    user.passwordResetExpires = new Date(Date.now() + 60 * 60000); // 1 hour
    await user.save();

    await logActivity(
      user._id,
      "PASSWORD_RESET_REQUEST",
      `Reset requested for email: ${email}`,
    );

    const resetLink = `http://localhost:3000/pages/reset-password.html?token=${resetToken}&email=${encodeURIComponent(email)}`;

    res.json({
      message: "Password reset token generated",
      resetToken,
      resetLink,
    });
  } catch (err) {
    res.status(500).json({ error: "Server error: " + err.message });
  }
});

// ══════════════════════════════════════════════════════════════
//  MODULE 2C — RESET PASSWORD (Verify Token & Update)
// ══════════════════════════════════════════════════════════════
app.post("/reset-password", async (req, res) => {
  try {
    const { token, email, newPassword } = req.body;

    if (!token || !email || !newPassword)
      return res.status(400).json({ error: "All fields are required" });

    if (newPassword.length < 8)
      return res
        .status(400)
        .json({ error: "Password must be at least 8 characters" });

    if (!/[A-Z]/.test(newPassword))
      return res
        .status(400)
        .json({ error: "Password must contain at least one uppercase letter" });

    if (!/[0-9]/.test(newPassword))
      return res
        .status(400)
        .json({ error: "Password must contain at least one number" });

    if (!/[!@#$%^&*(),.?":{}|<>]/.test(newPassword))
      return res
        .status(400)
        .json({
          error: "Password must contain at least one special character",
        });

    const user = await User.findOne({ email: email.toLowerCase() });
    if (!user) return res.status(404).json({ error: "User not found" });

    if (!user.passwordResetToken || user.passwordResetToken !== token) {
      return res.status(400).json({ error: "Invalid reset token" });
    }

    if (new Date() > user.passwordResetExpires) {
      return res.status(400).json({ error: "Reset token has expired" });
    }

    user.password = await bcrypt.hash(newPassword, 12);
    user.passwordResetToken = null;
    user.passwordResetExpires = null;
    user.failedLoginAttempts = 0;
    user.isLocked = false;
    user.lockUntil = null;
    await user.save();

    await logActivity(
      user._id,
      "PASSWORD_RESET",
      `Password reset successfully`,
    );

    res.json({
      message:
        "Password reset successful! You can now login with your new password.",
    });
  } catch (err) {
    res.status(500).json({ error: "Server error: " + err.message });
  }
});

// ══════════════════════════════════════════════════════════════
//  MODULE 3 — GET CURRENT USER
// ══════════════════════════════════════════════════════════════
app.get("/me", authMiddleware, async (req, res) => {
  try {
    const user = await User.findById(req.userId).select("-password");
    if (!user) return res.status(404).json({ error: "User not found" });
    res.json(user);
  } catch (err) {
    res.status(500).json({ error: "Server error" });
  }
});

// ══════════════════════════════════════════════════════════════
//  MODULE 3B — DASHBOARD INSIGHTS (Stats for Normal User)
// ══════════════════════════════════════════════════════════════
app.get("/dashboard-insights", authMiddleware, async (req, res) => {
  try {
    const user = await User.findById(req.userId);
    const userActivities = await Activity.find({ userId: req.userId })
      .sort({ timestamp: -1 })
      .limit(10);

    const lastLogin = user.lastLogin
      ? new Date(user.lastLogin).toLocaleString("en-IN", {
          day: "2-digit",
          month: "short",
          year: "numeric",
          hour: "2-digit",
          minute: "2-digit",
          hour12: true,
        })
      : "Never";

    res.json({
      user: { username: user.username, email: user.email },
      lastLogin,
      joinedDate: new Date(user.createdAt).toLocaleDateString("en-IN"),
      recentActivity: userActivities,
      activityCount: userActivities.length,
    });
  } catch (err) {
    res.status(500).json({ error: "Server error" });
  }
});

// ══════════════════════════════════════════════════════════════
//  MODULE 3C — ADMIN DASHBOARD (Stats for Admin Users)
// ══════════════════════════════════════════════════════════════
app.get(
  "/admin-dashboard",
  authMiddleware,
  adminMiddleware,
  async (req, res) => {
    try {
      const totalUsers = await User.countDocuments();
      const admins = await User.countDocuments({ role: "admin" });
      const normalUsers = await User.countDocuments({ role: "user" });
      const recentUsers = await User.find()
        .sort({ createdAt: -1 })
        .limit(5)
        .select("-password");

      const recentActivity = await Activity.find()
        .sort({ timestamp: -1 })
        .limit(20)
        .populate("userId", "username email");

      res.json({
        totalUsers,
        admins,
        normalUsers,
        recentUsers,
        recentActivity,
      });
    } catch (err) {
      res.status(500).json({ error: "Server error" });
    }
  },
);

// ══════════════════════════════════════════════════════════════
//  MODULE 4 — ADVANCED SEARCH (with filters)
// ══════════════════════════════════════════════════════════════
app.get("/search", authMiddleware, async (req, res) => {
  try {
    const { q, filterType, filterDate } = req.query;

    if (!q || q.trim().length < 2)
      return res
        .status(400)
        .json({ error: "Search query must be at least 2 characters" });

    let query = {
      $or: [
        { username: new RegExp(q.trim(), "i") },
        { email: new RegExp(q.trim(), "i") },
      ],
      _id: { $ne: req.userId },
    };

    if (filterType) {
      query.role = filterType;
    }

    if (filterDate) {
      const days = parseInt(filterDate);
      const since = new Date(Date.now() - days * 24 * 60 * 60 * 1000);
      query.createdAt = { $gte: since };
    }

    const users = await User.find(query)
      .select("username email role createdAt lastLogin")
      .limit(20);

    res.json({ results: users, count: users.length });
  } catch (err) {
    res.status(500).json({ error: "Server error" });
  }
});

// ══════════════════════════════════════════════════════════════
//  MODULE 5 — PROFILE MANAGEMENT
// ══════════════════════════════════════════════════════════════
app.put("/profile", authMiddleware, async (req, res) => {
  try {
    const { username, email } = req.body;

    if (!username && !email)
      return res
        .status(400)
        .json({ error: "Provide at least one field to update" });

    if (username && username.length < 3)
      return res
        .status(400)
        .json({ error: "Username must be at least 3 characters" });

    if (email) {
      const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
      if (!emailRegex.test(email))
        return res.status(400).json({ error: "Invalid email format" });
    }

    if (username || email) {
      const query = [];
      if (username) query.push({ username });
      if (email) query.push({ email: email.toLowerCase() });
      const conflict = await User.findOne({
        $or: query,
        _id: { $ne: req.userId },
      });
      if (conflict) {
        const field = conflict.username === username ? "Username" : "Email";
        return res.status(409).json({ error: `${field} already taken` });
      }
    }

    const updateData = {};
    if (username) updateData.username = username;
    if (email) updateData.email = email.toLowerCase();

    const updated = await User.findByIdAndUpdate(req.userId, updateData, {
      new: true,
    }).select("-password");

    await logActivity(
      req.userId,
      "PROFILE_UPDATE",
      `Updated: ${Object.keys(updateData).join(", ")}`,
    );

    res.json({ message: "Profile updated successfully", user: updated });
  } catch (err) {
    res.status(500).json({ error: "Server error: " + err.message });
  }
});

// ══════════════════════════════════════════════════════════════
//  MODULE 5B — CHANGE PASSWORD
// ══════════════════════════════════════════════════════════════
app.post("/change-password", authMiddleware, async (req, res) => {
  try {
    const { currentPassword, newPassword } = req.body;

    if (!currentPassword || !newPassword)
      return res.status(400).json({ error: "Both passwords are required" });

    const user = await User.findById(req.userId);
    const isMatch = await bcrypt.compare(currentPassword, user.password);

    if (!isMatch)
      return res.status(401).json({ error: "Current password is incorrect" });

    if (newPassword.length < 8)
      return res
        .status(400)
        .json({ error: "Password must be at least 8 characters" });

    if (!/[A-Z]/.test(newPassword))
      return res
        .status(400)
        .json({ error: "Password must contain at least one uppercase letter" });

    if (!/[0-9]/.test(newPassword))
      return res
        .status(400)
        .json({ error: "Password must contain at least one number" });

    if (!/[!@#$%^&*(),.?":{}|<>]/.test(newPassword))
      return res
        .status(400)
        .json({
          error: "Password must contain at least one special character",
        });

    user.password = await bcrypt.hash(newPassword, 12);
    await user.save();

    await logActivity(req.userId, "PASSWORD_CHANGED", `User changed password`);

    res.json({ message: "Password changed successfully" });
  } catch (err) {
    res.status(500).json({ error: "Server error: " + err.message });
  }
});

// ══════════════════════════════════════════════════════════════
//  MODULE 6 — ACTIVITY HISTORY
// ══════════════════════════════════════════════════════════════
app.get("/activity", authMiddleware, async (req, res) => {
  try {
    const activities = await Activity.find({ userId: req.userId })
      .sort({ timestamp: -1 })
      .limit(50);
    res.json({ activities });
  } catch (err) {
    res.status(500).json({ error: "Server error" });
  }
});

// ══════════════════════════════════════════════════════════════
//  MODULE 7 — PASSWORD INTELLIGENCE (AI-based with Smart Detection)
// ══════════════════════════════════════════════════════════════
app.post("/password-check", (req, res) => {
  const { password } = req.body;
  if (!password) return res.status(400).json({ error: "Password is required" });

  let score = 0;
  const suggestions = [];
  const checks = {};

  // Length
  if (password.length >= 12) {
    score += 2;
    checks.length = true;
  } else if (password.length >= 8) {
    score += 1;
    checks.length = "partial";
    suggestions.push("Increase length to 12+ characters");
  } else {
    checks.length = false;
    suggestions.push("Password too short (min 8 characters)");
  }

  // Uppercase
  if (/[A-Z]/.test(password)) {
    score += 2;
    checks.uppercase = true;
  } else {
    checks.uppercase = false;
    suggestions.push("Add at least one uppercase letter (A-Z)");
  }

  // Lowercase
  if (/[a-z]/.test(password)) {
    score += 1;
    checks.lowercase = true;
  } else {
    checks.lowercase = false;
    suggestions.push("Add at least one lowercase letter (a-z)");
  }

  // Numbers
  if (/[0-9]/.test(password)) {
    score += 2;
    checks.numbers = true;
  } else {
    checks.numbers = false;
    suggestions.push("Add at least one number (0-9)");
  }

  // Special characters
  if (/[!@#$%^&*(),.?":{}|<>_\-+=\[\]\\;'`~]/.test(password)) {
    score += 2;
    checks.special = true;
  } else {
    checks.special = false;
    suggestions.push("Add special characters like !@#$%^&*");
  }

  // No spaces
  if (!/\s/.test(password)) {
    score += 1;
    checks.noSpaces = true;
  } else {
    checks.noSpaces = false;
    suggestions.push("Remove spaces from password");
  }

  // ENHANCED: Common passwords check
  const commonPasswords = [
    "password",
    "password123",
    "123456",
    "12345678",
    "qwerty",
    "abc123",
    "letmein",
    "admin",
    "welcome",
    "login",
    "monkey",
    "dragon",
    "master",
    "sunshine",
    "princess",
  ];
  const lowerPwd = password.toLowerCase();
  const hasCommon = commonPasswords.some(
    (p) => lowerPwd === p || lowerPwd.includes(p),
  );
  if (hasCommon) {
    score -= 3;
    checks.commonPatterns = false;
    suggestions.push(
      '🚨 Avoid common passwords like "password", "123456", "qwerty"',
    );
  } else {
    checks.commonPatterns = true;
  }

  // ENHANCED: Repeated characters (aaaa, 1111, etc.)
  if (/(.)\1{2,}/.test(password)) {
    score -= 1;
    checks.repeatedChars = false;
    suggestions.push('Avoid repeating characters (e.g., "aaaa", "1111")');
  } else {
    checks.repeatedChars = true;
  }

  // ENHANCED: Sequential characters (abc, 123, etc.)
  if (
    /(?:abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|nop|opq|pqr|qrs|rst|stu|tuv|uvw|vwx|wxy|xyz|012|123|234|345|456|567|678|789)/i.test(
      password,
    )
  ) {
    score -= 1;
    checks.sequentialChars = false;
    suggestions.push('Avoid sequential characters (e.g., "abc", "123", "xyz")');
  } else {
    checks.sequentialChars = true;
  }

  // ENHANCED: Keyboard patterns (qwerty, zxcvbn, etc.)
  const keyboardPatterns = ["qwerty", "asdfgh", "zxcvbn", "qwertyuiop"];
  const hasKeyboard = keyboardPatterns.some((p) => lowerPwd.includes(p));
  if (hasKeyboard) {
    score -= 1;
    checks.keyboardPatterns = false;
    suggestions.push("Avoid keyboard patterns (qwerty, asdfgh, zxcvbn)");
  } else {
    checks.keyboardPatterns = true;
  }

  // Entropy bonus (character variety)
  const uniqueChars = new Set(password).size;
  if (uniqueChars >= 10) {
    score += 1;
    checks.entropy = true;
  } else {
    checks.entropy = false;
  }

  // Determine strength
  let strength, color, percentage;
  if (score <= 2) {
    strength = "Very Weak";
    color = "#ff2d55";
    percentage = 15;
  } else if (score <= 4) {
    strength = "Weak";
    color = "#ff6b35";
    percentage = 35;
  } else if (score <= 6) {
    strength = "Medium";
    color = "#ffd60a";
    percentage = 55;
  } else if (score <= 8) {
    strength = "Strong";
    color = "#30d158";
    percentage = 80;
  } else {
    strength = "Very Strong";
    color = "#32ade6";
    percentage = 100;
  }

  // AI tip
  let aiTip = "";
  if (strength === "Very Weak" || strength === "Weak") {
    aiTip =
      '🤖 AI Tip: Your password is easily guessable. Try a passphrase like "Coffee$Runs@2024!" — memorable yet secure.';
  } else if (strength === "Medium") {
    aiTip =
      '🤖 AI Tip: Getting better! Mix in more variety. Try replacing letters with symbols: "a→@", "s→$", "o→0".';
  } else if (strength === "Strong") {
    aiTip =
      "🤖 AI Tip: Good password! Consider adding more length (14+ chars) or using a password manager.";
  } else {
    aiTip =
      "🤖 AI Tip: Excellent password! Store it safely using a password manager like Bitwarden or 1Password.";
  }

  res.json({ strength, score, color, percentage, checks, suggestions, aiTip });
});

// ══════════════════════════════════════════════════════════════
//  MODULE 8 — ADMIN: VIEW ALL USERS
// ══════════════════════════════════════════════════════════════
app.get("/admin/users", authMiddleware, adminMiddleware, async (req, res) => {
  try {
    const users = await User.find().select("-password").sort({ createdAt: -1 });
    res.json({ users, count: users.length });
  } catch (err) {
    res.status(500).json({ error: "Server error" });
  }
});

// ══════════════════════════════════════════════════════════════
//  MODULE 8B — ADMIN: DELETE USER
// ══════════════════════════════════════════════════════════════
app.delete(
  "/admin/users/:userId",
  authMiddleware,
  adminMiddleware,
  async (req, res) => {
    try {
      const { userId } = req.params;

      if (userId === req.userId.toString()) {
        return res
          .status(400)
          .json({ error: "Cannot delete your own account" });
      }

      const userToDelete = await User.findById(userId);
      if (!userToDelete)
        return res.status(404).json({ error: "User not found" });

      await User.findByIdAndDelete(userId);
      await Activity.deleteMany({ userId });

      await logActivity(
        req.userId,
        "ADMIN_DELETE_USER",
        `Deleted user: ${userToDelete.username} (${userToDelete.email})`,
      );

      res.json({
        message: `User ${userToDelete.username} and all their data have been deleted`,
      });
    } catch (err) {
      res.status(500).json({ error: "Server error" });
    }
  },
);

// ══════════════════════════════════════════════════════════════
//  MODULE 8C — ADMIN: MONITOR ACTIVITY
// ══════════════════════════════════════════════════════════════
app.get(
  "/admin/activity",
  authMiddleware,
  adminMiddleware,
  async (req, res) => {
    try {
      const activities = await Activity.find()
        .populate("userId", "username email role")
        .sort({ timestamp: -1 })
        .limit(100);
      res.json({ activities, count: activities.length });
    } catch (err) {
      res.status(500).json({ error: "Server error" });
    }
  },
);

// ─── Start Server ─────────────────────────────────────────────
app.listen(PORT, () => {
  console.log(`🚀 Smart UMS running on http://localhost:${PORT}`);
  console.log(`📡 API Endpoints:`);
  console.log(`   USER ENDPOINTS:`);
  console.log(`   POST   /register`);
  console.log(`   POST   /login`);
  console.log(`   POST   /forgot-password`);
  console.log(`   POST   /reset-password`);
  console.log(`   GET    /me`);
  console.log(`   GET    /dashboard-insights`);
  console.log(`   GET    /search?q=...&filterType=...&filterDate=...`);
  console.log(`   PUT    /profile`);
  console.log(`   POST   /change-password`);
  console.log(`   GET    /activity`);
  console.log(`   POST   /password-check`);
  console.log(`   ADMIN ENDPOINTS:`);
  console.log(`   GET    /admin-dashboard`);
  console.log(`   GET    /admin/users`);
  console.log(`   DELETE /admin/users/:userId`);
  console.log(`   GET    /admin/activity`);
});
