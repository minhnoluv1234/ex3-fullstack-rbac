const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const User = require("../models/User");
const { authenticate } = require("../middleware/auth");
const { fail, detail, assertAllowed, userDTO } = require("../utils/http");

const router = express.Router();
router.post("/auth/tokens", async (req, res) => {
  assertAllowed(req.body, ["grantType", "email", "password"]);
  const { grantType, email, password } = req.body;
  const errors = [];
  if (grantType !== "password") errors.push(detail("grantType", "INVALID_VALUE", "grantType phải là password."));
  if (typeof email !== "string" || !email.trim()) errors.push(detail("email", "REQUIRED", "Email là bắt buộc."));
  if (typeof password !== "string" || !password) errors.push(detail("password", "REQUIRED", "Mật khẩu là bắt buộc."));
  if (errors.length) fail(400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", errors);

  const user = await User.findOne({ email: email.trim().toLowerCase() }).select("+passwordHash");
  // So sánh hash giả để tránh chênh lệch thời gian quá lớn giữa email tồn tại/không tồn tại.
  const hash = user?.passwordHash || "$2a$10$31amS96b.OGsdaau2pxC7ufUtXVEVs2RZo6fXSJFXXFPioXWCJVlS";
  const matches = await bcrypt.compare(password, hash);
  if (!user || user.status === "deleted" || !matches) {
    fail(401, "INVALID_CREDENTIALS", "Email hoặc mật khẩu không đúng.");
  }
  if (user.status === "locked") fail(403, "ACCOUNT_LOCKED", "Tài khoản đã bị khóa.");
  user.lastLoginAt = new Date();
  await user.save();
  const expiresIn = Number(process.env.ACCESS_TOKEN_TTL || 3600);
  const accessToken = jwt.sign({ sub: String(user._id) }, process.env.JWT_SECRET, { algorithm: "HS256", expiresIn });
  res.status(200).json({ tokenType: "Bearer", accessToken, expiresIn });
});

router.get("/me", authenticate, async (req, res) => {
  res.json({ ...userDTO(req.user), permissions: req.permissions });
});

module.exports = router;
