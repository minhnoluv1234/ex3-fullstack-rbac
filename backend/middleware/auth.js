const jwt = require("jsonwebtoken");
const User = require("../models/User");
const { fail, validId } = require("../utils/http");
const { effectivePermissions } = require("../utils/rbac");

async function authenticate(req, res, next) {
  const auth = req.get("Authorization") || "";
  if (!/^Bearer\s+\S+$/.test(auth)) fail(401, "UNAUTHENTICATED", "Bạn chưa đăng nhập.");
  let payload;
  try {
    payload = jwt.verify(auth.slice(7), process.env.JWT_SECRET, { algorithms: ["HS256"] });
  } catch (err) {
    if (err.name === "TokenExpiredError") fail(401, "TOKEN_EXPIRED", "Phiên đăng nhập đã hết hạn.");
    fail(401, "INVALID_TOKEN", "Token không hợp lệ.");
  }
  if (!validId(payload.sub)) fail(401, "INVALID_TOKEN", "Token không hợp lệ.");
  const user = await User.findById(payload.sub).populate("roles");
  if (!user || user.status === "deleted") fail(401, "INVALID_TOKEN", "Tài khoản không còn hoạt động.");
  if (user.status === "locked") fail(403, "ACCOUNT_LOCKED", "Tài khoản đã bị khóa.");
  req.user = user;
  req.permissions = effectivePermissions(user.roles);
  next();
}

function requirePermission(code) {
  return (req, res, next) => {
    if (!req.permissions.includes(code)) fail(403, "FORBIDDEN", "Bạn không có quyền thực hiện thao tác này.");
    next();
  };
}

module.exports = { authenticate, requirePermission };
