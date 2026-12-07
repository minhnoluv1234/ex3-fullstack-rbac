const User = require("../models/User");
const { fail } = require("./http");

function effectivePermissions(roles) {
  return [...new Set(roles.flatMap((role) => role.permissions || []))].sort();
}

function ensureRoleWithinAuthority(rolePermissions, ownPermissions) {
  const own = new Set(ownPermissions);
  if (rolePermissions.some((permission) => !own.has(permission))) {
    fail(403, "PRIVILEGE_ESCALATION", "Không thể gán hoặc thay đổi quyền vượt thẩm quyền của bạn.");
  }
}

function ensurePermissionChangesWithinAuthority(previous, next, ownPermissions) {
  const before = new Set(previous);
  const after = new Set(next);
  const changed = [...before].filter((p) => !after.has(p)).concat([...after].filter((p) => !before.has(p)));
  ensureRoleWithinAuthority(changed, ownPermissions);
}

async function ensureNotLastSuperAdmin(user) {
  if (user.status !== "active" || !user.roles.some((role) => role.code === "super-admin")) return;
  const current = user.roles.find((role) => role.code === "super-admin");
  const activeCount = await User.countDocuments({ status: "active", roles: current._id });
  if (activeCount <= 1) {
    fail(409, "LAST_SUPER_ADMIN", "Phải còn ít nhất một super-admin đang hoạt động.");
  }
}

module.exports = { effectivePermissions, ensureRoleWithinAuthority, ensurePermissionChangesWithinAuthority, ensureNotLastSuperAdmin };
