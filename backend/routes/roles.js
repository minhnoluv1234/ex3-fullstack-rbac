const express = require("express");
const Role = require("../models/Role");
const User = require("../models/User");
const Permission = require("../models/Permission");
const { requirePermission } = require("../middleware/auth");
const { fail, detail, assertAllowed, expectId, roleDTO, permissionDTO, listResponse, parseQuery, escapeRegExp, validateRole } = require("../utils/http");
const { ensureRoleWithinAuthority, ensurePermissionChangesWithinAuthority } = require("../utils/rbac");
const router = express.Router();

async function getRole(id) {
  expectId(id, "vai trò", "ROLE_NOT_FOUND");
  const role = await Role.findById(id);
  if (!role) fail(404, "ROLE_NOT_FOUND", "Không tìm thấy vai trò.");
  return role;
}

async function validatePermissions(permissions) {
  if (!Array.isArray(permissions) || permissions.some((p) => typeof p !== "string")) {
    fail(400, "VALIDATION_ERROR", "Danh sách quyền không hợp lệ.", [detail("permissions", "INVALID_TYPE", "permissions phải là mảng chuỗi.")]);
  }
  const unique = [...new Set(permissions)];
  const known = await Permission.find({ code: { $in: unique } }).select("code");
  const available = new Set(known.map((p) => p.code));
  const unknown = unique.filter((code) => !available.has(code));
  if (unknown.length) fail(400, "PERMISSION_NOT_FOUND", "Có quyền không tồn tại.", unknown.map((code) => detail("permissions", "NOT_FOUND", `Không tồn tại quyền '${code}'.`)));
  return unique;
}

const countUsers = (roleId) => User.countDocuments({ roles: roleId, status: { $ne: "deleted" } });

router.get("/", requirePermission("roles:read"), async (req, res) => {
  const { q, page, limit, sort } = parseQuery(req.query, {
    sorts: ["name", "code", "createdAt"], defaultSort: "name",
  });
  const filter = q ? { $or: [{ code: new RegExp(escapeRegExp(q), "i") }, { name: new RegExp(escapeRegExp(q), "i") }] } : {};
  const [roles, total] = await Promise.all([
    Role.find(filter).sort(sort).skip((page - 1) * limit).limit(limit),
    Role.countDocuments(filter),
  ]);
  const counts = await Promise.all(roles.map((r) => countUsers(r._id)));
  res.json(listResponse(roles.map((r, i) => roleDTO(r, counts[i])), page, limit, total));
});

router.post("/", requirePermission("roles:create"), async (req, res) => {
  assertAllowed(req.body, ["code", "name", "description", "permissions"]);
  validateRole(req.body, true);
  if (!Object.hasOwn(req.body, "permissions")) fail(400, "VALIDATION_ERROR", "Thiếu permissions.", [detail("permissions", "REQUIRED", "permissions là bắt buộc.")]);
  const permissions = await validatePermissions(req.body.permissions);
  ensureRoleWithinAuthority(permissions, req.permissions);
  const role = await Role.create({
    code: req.body.code, name: req.body.name.trim(), description: req.body.description?.trim() || "", permissions,
    isSystem: false,
  });
  res.location(`/api/v1/roles/${role.id}`).status(201).json(roleDTO(role, 0));
});

router.get("/:roleId", requirePermission("roles:read"), async (req, res) => {
  const role = await getRole(req.params.roleId);
  res.json(roleDTO(role, await countUsers(role._id)));
});

router.patch("/:roleId", requirePermission("roles:update"), async (req, res) => {
  assertAllowed(req.body, ["name", "description"]);
  if (!Object.keys(req.body).length) fail(400, "VALIDATION_ERROR", "Cần có ít nhất một trường để cập nhật.");
  validateRole(req.body, false);
  const role = await getRole(req.params.roleId);
  if (Object.hasOwn(req.body, "name")) role.name = req.body.name.trim();
  if (Object.hasOwn(req.body, "description")) role.description = req.body.description.trim();
  await role.save();
  res.json(roleDTO(role, await countUsers(role.id)));
});

router.delete("/:roleId", requirePermission("roles:delete"), async (req, res) => {
  const role = await getRole(req.params.roleId);
  if (role.isSystem) fail(409, "SYSTEM_ROLE_PROTECTED", "Không thể xóa vai trò hệ thống.");
  if (await countUsers(role.id)) fail(409, "ROLE_IN_USE", "Vai trò đang được gán cho người dùng.");
  await role.deleteOne();
  res.status(204).end();
});

router.get("/:roleId/permissions", requirePermission("roles:read"), async (req, res) => {
  const role = await getRole(req.params.roleId);
  const permissions = await Permission.find({ code: { $in: role.permissions } }).sort({ resource: 1, code: 1 });
  res.json({ data: permissions.map(permissionDTO), meta: { totalItems: permissions.length } });
});

router.put("/:roleId/permissions", requirePermission("roles:update"), async (req, res) => {
  assertAllowed(req.body, ["permissions"]);
  if (!Object.hasOwn(req.body, "permissions")) fail(400, "VALIDATION_ERROR", "Thiếu permissions.");
  const role = await getRole(req.params.roleId);
  if (role.isSystem) fail(409, "SYSTEM_ROLE_PROTECTED", "Không thể đổi quyền của vai trò hệ thống.");
  const next = await validatePermissions(req.body.permissions);
  ensurePermissionChangesWithinAuthority(role.permissions, next, req.permissions);
  role.permissions = next;
  await role.save();
  res.json(roleDTO(role, await countUsers(role.id)));
});

module.exports = router;
