const mongoose = require("mongoose");

class ApiError extends Error {
  constructor(status, code, message, details) {
    super(message);
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

function fail(status, code, message, details) {
  throw new ApiError(status, code, message, details);
}

function detail(field, issue, message) {
  return { field, issue, message };
}

function assertAllowed(body, fields) {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    fail(400, "VALIDATION_ERROR", "Body phải là một đối tượng JSON.");
  }
  const invalid = Object.keys(body).filter((key) => !fields.includes(key));
  if (invalid.length) {
    fail(400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.",
      invalid.map((field) => detail(field, "FIELD_NOT_ALLOWED", `Không cho phép trường '${field}'.`)));
  }
}

function validId(value) {
  return typeof value === "string" && /^[a-f0-9]{24}$/i.test(value);
}

function expectId(id, name, code) {
  if (!validId(id)) fail(404, code, `Không tìm thấy ${name}.`);
}

function userDTO(user) {
  return {
    id: String(user._id), email: user.email, fullName: user.fullName,
    phone: user.phone ?? null, status: user.status,
    roles: (user.roles || []).map((role) => ({
      id: String(role._id || role), code: role.code, name: role.name,
    })),
    lastLoginAt: user.lastLoginAt ?? null,
    createdAt: user.createdAt, updatedAt: user.updatedAt,
  };
}

function roleDTO(role, userCount) {
  const data = {
    id: String(role._id), code: role.code, name: role.name,
    description: role.description || "", isSystem: role.isSystem,
    permissions: [...role.permissions],
    createdAt: role.createdAt, updatedAt: role.updatedAt,
  };
  if (userCount !== undefined) data.userCount = userCount;
  return data;
}

function permissionDTO(permission) {
  return {
    code: permission.code, resource: permission.resource,
    action: permission.action, description: permission.description || "",
  };
}

function listResponse(data, page, limit, totalItems) {
  return { data, meta: { page, limit, totalItems, totalPages: Math.max(1, Math.ceil(totalItems / limit)) } };
}

function parseQuery(query, { sorts, defaultSort, roleId = false, status = false }) {
  const problems = [];
  const allowed = ["q", "sort", "page", "limit", ...(roleId ? ["roleId"] : []), ...(status ? ["status"] : [])];
  for (const key of Object.keys(query)) {
    if (!allowed.includes(key)) problems.push(detail(key, "INVALID_VALUE", `Tham số '${key}' không được hỗ trợ.`));
  }
  const page = query.page === undefined ? 1 : Number(query.page);
  const limit = query.limit === undefined ? 10 : Number(query.limit);
  if (!Number.isSafeInteger(page) || page < 1) problems.push(detail("page", "INVALID_VALUE", "page phải là số nguyên >= 1."));
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100) problems.push(detail("limit", "INVALID_VALUE", "limit phải từ 1 đến 100."));
  const sort = query.sort ?? defaultSort;
  const field = typeof sort === "string" ? sort.replace(/^-/, "") : "";
  if (!sorts.includes(field)) problems.push(detail("sort", "INVALID_VALUE", "Trường sắp xếp không hợp lệ."));
  const q = query.q === undefined ? "" : query.q;
  if (typeof q !== "string" || (q.trim() && q.trim().length < 2)) {
    problems.push(detail("q", "INVALID_VALUE", "q cần tối thiểu 2 ký tự."));
  }
  if (roleId && query.roleId !== undefined && !validId(query.roleId)) {
    problems.push(detail("roleId", "INVALID_VALUE", "roleId phải là ObjectId hợp lệ."));
  }
  if (status && query.status !== undefined && !["active", "locked"].includes(query.status)) {
    problems.push(detail("status", "INVALID_VALUE", "status phải là active hoặc locked."));
  }
  if (problems.length) fail(400, "INVALID_QUERY_PARAMETER", "Tham số truy vấn không hợp lệ.", problems);
  return { page, limit, sort, q: q.trim(), roleId: query.roleId, status: query.status };
}

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

const EMAIL = /^\S+@\S+\.\S+$/;
const PHONE = /^\+[1-9]\d{7,14}$/;
const PASSWORD = /^(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,}$/;
const ROLE_CODE = /^[a-z][a-z0-9-]{2,49}$/;

function validateUser(body, create) {
  const errors = [];
  if (create || Object.hasOwn(body, "email")) {
    if (typeof body.email !== "string" || !EMAIL.test(body.email.trim())) {
      errors.push(detail("email", "INVALID_VALUE", "Email không đúng định dạng."));
    }
  }
  if (create || Object.hasOwn(body, "fullName")) {
    if (typeof body.fullName !== "string" || body.fullName.trim().length < 2 || body.fullName.trim().length > 100) {
      errors.push(detail("fullName", "INVALID_VALUE", "Họ tên phải dài 2–100 ký tự."));
    }
  }
  if (Object.hasOwn(body, "phone") && body.phone !== null && (typeof body.phone !== "string" || !PHONE.test(body.phone))) {
    errors.push(detail("phone", "INVALID_VALUE", "Số điện thoại phải theo chuẩn E.164 (+849...)."));
  }
  if (create && (typeof body.password !== "string" || !PASSWORD.test(body.password))) {
    errors.push(detail("password", "WEAK_PASSWORD", "Mật khẩu cần >=8 ký tự, có chữ hoa, số và ký tự đặc biệt."));
  }
  if (Object.hasOwn(body, "status") && !["active", "locked"].includes(body.status)) {
    errors.push(detail("status", "INVALID_VALUE", "Trạng thái chỉ được active hoặc locked."));
  }
  if (errors.length) fail(400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", errors);
}

function validateRole(body, create) {
  const errors = [];
  if (create && (typeof body.code !== "string" || !ROLE_CODE.test(body.code))) {
    errors.push(detail("code", "INVALID_VALUE", "Mã vai trò không đúng quy tắc."));
  }
  if ((create || Object.hasOwn(body, "name")) &&
      (typeof body.name !== "string" || body.name.trim().length < 2 || body.name.trim().length > 100)) {
    errors.push(detail("name", "INVALID_VALUE", "Tên vai trò phải dài 2–100 ký tự."));
  }
  if (Object.hasOwn(body, "description") && typeof body.description !== "string") {
    errors.push(detail("description", "INVALID_VALUE", "Mô tả phải là chuỗi."));
  }
  if (errors.length) fail(400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", errors);
}

function errorHandler(err, req, res, next) {
  if (res.headersSent) return next(err);
  if (err.type === "entity.parse.failed") {
    return res.status(400).json({ error: { code: "MALFORMED_JSON", message: "JSON không đúng cú pháp." } });
  }
  if (err instanceof mongoose.Error.ValidationError) {
    const details = Object.entries(err.errors).map(([field, e]) => detail(field, "INVALID_VALUE", e.message));
    return res.status(400).json({ error: { code: "VALIDATION_ERROR", message: "Dữ liệu đầu vào không hợp lệ.", details } });
  }
  if (err.code === 11000) {
    const code = err.keyPattern?.email ? "EMAIL_ALREADY_EXISTS" : "ROLE_CODE_EXISTS";
    return res.status(409).json({ error: { code, message: code === "EMAIL_ALREADY_EXISTS" ? "Email đã tồn tại." : "Mã vai trò đã tồn tại." } });
  }
  if (err instanceof ApiError) {
    const error = { code: err.code, message: err.message };
    if (err.details?.length) error.details = err.details;
    return res.status(err.status).json({ error });
  }
  console.error("Internal server error", err);
  return res.status(500).json({ error: { code: "INTERNAL_ERROR", message: "Lỗi máy chủ nội bộ." } });
}

module.exports = {
  fail, detail, assertAllowed, validId, expectId, userDTO, roleDTO, permissionDTO,
  listResponse, parseQuery, escapeRegExp, validateUser, validateRole,
  errorHandler, ApiError,
};
