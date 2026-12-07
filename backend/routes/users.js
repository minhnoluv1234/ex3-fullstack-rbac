const express = require("express");
const bcrypt = require("bcryptjs");
const User = require("../models/User");
const Role = require("../models/Role");
const { requirePermission } = require("../middleware/auth");
const { fail, detail, assertAllowed, expectId, userDTO, listResponse, parseQuery, escapeRegExp, validateUser, validId } = require("../utils/http");
const { ensureRoleWithinAuthority, ensureNotLastSuperAdmin } = require("../utils/rbac");
const router = express.Router();

async function getUser(id) {
  expectId(id, "người dùng", "USER_NOT_FOUND");
  const user = await User.findOne({ _id: id, status: { $ne: "deleted" } }).populate("roles");
  if (!user) fail(404, "USER_NOT_FOUND", "Không tìm thấy người dùng.");
  return user;
}

async function getRole(id) {
  expectId(id, "vai trò", "ROLE_NOT_FOUND");
  const role = await Role.findById(id);
  if (!role) fail(404, "ROLE_NOT_FOUND", "Không tìm thấy vai trò.");
  return role;
}

router.get("/", requirePermission("users:read"), async (req, res) => {
  const { q, status, roleId, page, limit, sort } = parseQuery(req.query, {
    sorts: ["fullName", "email", "createdAt", "lastLoginAt"], defaultSort: "-createdAt", roleId: true, status: true,
  });
  const filter = { status: { $ne: "deleted" } };
  if (status) filter.status = status;
  if (roleId) filter.roles = roleId;
  if (q) {
    const regex = new RegExp(escapeRegExp(q), "i");
    filter.$or = [{ fullName: regex }, { email: regex }];
  }
  const [users, total] = await Promise.all([
    User.find(filter).sort(sort).skip((page - 1) * limit).limit(limit).populate("roles"),
    User.countDocuments(filter),
  ]);
  res.json(listResponse(users.map(userDTO), page, limit, total));
});

router.post("/", requirePermission("users:create"), async (req, res) => {
  assertAllowed(req.body, ["email", "fullName", "phone", "password", "roleIds"]);
  validateUser(req.body, true);
  let roles;
  if (Object.hasOwn(req.body, "roleIds")) {
    if (!Array.isArray(req.body.roleIds) || req.body.roleIds.some((id) => !validId(id))) {
      fail(400, "VALIDATION_ERROR", "roleIds không hợp lệ.", [detail("roleIds", "INVALID_TYPE", "roleIds phải là mảng ObjectId.")]);
    }
    if (!req.permissions.includes("roles:assign")) {
      fail(403, "FORBIDDEN", "Bạn không có quyền gán vai trò.");
    }
    const ids = [...new Set(req.body.roleIds)];
    roles = await Role.find({ _id: { $in: ids } });
    if (roles.length !== ids.length) fail(400, "ROLE_NOT_FOUND", "Có vai trò không tồn tại.");
    for (const role of roles) ensureRoleWithinAuthority(role.permissions, req.permissions);
  }
  if (!roles?.length) {
    const member = await Role.findOne({ code: "member" });
    if (!member) fail(500, "INTERNAL_ERROR", "Chưa seed vai trò member.");
    roles = [member];
  }
  const passwordHash = await bcrypt.hash(req.body.password, 12);
  const user = await User.create({
    email: req.body.email.trim().toLowerCase(), fullName: req.body.fullName.trim(),
    phone: req.body.phone || null, passwordHash, roles: roles.map((r) => r._id),
  });
  await user.populate("roles");
  res.location(`/api/v1/users/${user._id}`).status(201).json(userDTO(user));
});

router.get("/:userId", requirePermission("users:read"), async (req, res) => {
  res.json(userDTO(await getUser(req.params.userId)));
});

router.patch("/:userId", requirePermission("users:update"), async (req, res) => {
  assertAllowed(req.body, ["fullName", "email", "phone", "status"]);
  if (!Object.keys(req.body).length) fail(400, "VALIDATION_ERROR", "Cần có ít nhất một trường để cập nhật.");
  validateUser(req.body, false);
  const user = await getUser(req.params.userId);
  const nextStatus = req.body.status;
  if (String(user.id) === String(req.user.id) && nextStatus === "locked") {
    fail(403, "SELF_ACTION_FORBIDDEN", "Bạn không thể tự khóa tài khoản.");
  }
  if (nextStatus === "locked" && user.status === "active") await ensureNotLastSuperAdmin(user);
  for (const key of Object.keys(req.body)) {
    if (key === "email") user.email = req.body.email.trim().toLowerCase();
    else if (key === "fullName") user.fullName = req.body.fullName.trim();
    else if (key === "phone") user.phone = req.body.phone || null;
    else user.status = nextStatus;
  }
  await user.save();
  res.json(userDTO(user));
});

router.delete("/:userId", requirePermission("users:delete"), async (req, res) => {
  const user = await getUser(req.params.userId);
  if (String(user.id) === String(req.user.id)) fail(403, "SELF_ACTION_FORBIDDEN", "Bạn không thể tự xóa tài khoản.");
  await ensureNotLastSuperAdmin(user);
  user.status = "deleted";
  await user.save();
  res.status(204).end();
});

router.get("/:userId/roles", requirePermission("users:read"), async (req, res) => {
  const user = await getUser(req.params.userId);
  res.json({ data: userDTO(user).roles, meta: { totalItems: user.roles.length } });
});

router.put("/:userId/roles/:roleId", requirePermission("roles:assign"), async (req, res) => {
  const user = await getUser(req.params.userId);
  const role = await getRole(req.params.roleId);
  ensureRoleWithinAuthority(role.permissions, req.permissions);
  // addToSet => gọi lại không tạo bản ghi trùng.
  await User.updateOne({ _id: user._id }, { $addToSet: { roles: role._id } });
  res.status(204).end();
});

router.delete("/:userId/roles/:roleId", requirePermission("roles:assign"), async (req, res) => {
  const user = await getUser(req.params.userId);
  const role = await getRole(req.params.roleId);
  if (String(user.id) === String(req.user.id)) fail(403, "SELF_ACTION_FORBIDDEN", "Không thể tự gỡ vai trò.");
  ensureRoleWithinAuthority(role.permissions, req.permissions);
  if (role.code === "super-admin" && user.roles.some((r) => String(r.id) === String(role.id))) {
    await ensureNotLastSuperAdmin(user);
  }
  await User.updateOne({ _id: user._id }, { $pull: { roles: role._id } });
  res.status(204).end();
});

module.exports = router;
