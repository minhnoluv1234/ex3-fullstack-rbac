// Các phép thử logic độc lập MongoDB, thực thi trên utils thực tế bằng module loader giả tối thiểu.
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const path = require("node:path");

function loadModule(file, mockRequire) {
  const module = { exports: {} };
  const source = fs.readFileSync(path.join(__dirname, "..", file), "utf8");
  vm.runInNewContext(`(function(require,module,exports){\n${source}\n})`, {}, { filename: file })(mockRequire, module, module.exports);
  return module.exports;
}
class ValidationError extends Error {}
const http = loadModule("utils/http.js", (name) => {
  if (name === "mongoose") return { Error: { ValidationError } };
  throw new Error(`Unexpected import ${name}`);
});
function loadRbac(countDocuments) {
  return loadModule("utils/rbac.js", (name) => {
    if (name === "../models/User") return { countDocuments };
    if (name === "./http") return http;
    throw new Error(`Unexpected import ${name}`);
  });
}

const rbac = loadRbac(async () => 2);

function checkError(fn, status, code) {
  assert.throws(fn, (error) => error.status === status && error.code === code);
}

test("ObjectId chỉ cho phép 24 chữ số hex", () => {
  assert.equal(http.validId("507f1f77bcf86cd799439011"), true);
  assert.equal(http.validId("abc"), false);
  assert.equal(http.validId("507f1f77bcf86cd79943901z"), false);
});
test("Tìm kiếm regex được thoát ký tự đặc biệt", () => {
  assert.equal(http.escapeRegExp("(nguyen).+"), "\\(nguyen\\)\\.\\+");
});
test("Phân trang, sắp xếp, query: chặn limit=500 / q=a", () => {
  const opts = { sorts: ["fullName", "createdAt"], defaultSort: "-createdAt", roleId: true, status: true };
  checkError(() => http.parseQuery({limit:"500"}, opts),400,"INVALID_QUERY_PARAMETER");
  checkError(() => http.parseQuery({q:"a"}, opts),400,"INVALID_QUERY_PARAMETER");
  checkError(() => http.parseQuery({sort:"password"}, opts),400,"INVALID_QUERY_PARAMETER");
  const valid = http.parseQuery({page:"2", limit:"10",q:" An ",status:"active"},opts);
  assert.equal(valid.page,2);assert.equal(valid.limit,10);assert.equal(valid.q,"An");
});
test("Allow-list chặn gửi roles trong PATCH", () => {
  checkError(() => http.assertAllowed({roles:[]},["fullName","phone","email","status"]),400,"VALIDATION_ERROR");
});
test("Mật khẩu yếu bị trả issue WEAK_PASSWORD", () => {
  assert.throws(() => http.validateUser({email:"a@b.com",fullName:"Nguyen",password:"123"},true), (error) =>
    error.status===400 && error.details.some((part)=>part.issue==="WEAK_PASSWORD"));
  assert.doesNotThrow(() => http.validateUser({email:"a@b.com",fullName:"Nguyen",password:"Sample@2026"},true));
});
test("DTO User không bao giờ lộ passwordHash", () => {
  const result = http.userDTO({_id:"ID",email:"a@b.com",fullName:"A B",passwordHash:"SECRET",roles:[],status:"active"});
  assert.equal(result.passwordHash,undefined);
  assert.equal(result._id,undefined);
});
test("Quyền hiệu lực hợp role, loại trùng, sắp xếp", () => {
  const result = rbac.effectivePermissions([{permissions:["users:read","roles:read"]},{permissions:["roles:read","roles:assign"]}]);
  assert.deepEqual(Array.from(result),["roles:assign","roles:read","users:read"]);
});
test("Không thể gán role có quyền vượt thẩm quyền", () => {
  checkError(()=>rbac.ensureRoleWithinAuthority(["users:delete"],["users:read"]),403,"PRIVILEGE_ESCALATION");
  assert.doesNotThrow(()=>rbac.ensureRoleWithinAuthority(["users:read"],["users:read","users:create"]));
});
test("Chặn thêm hoặc bớt permission mình không có", () => {
  checkError(()=>rbac.ensurePermissionChangesWithinAuthority(["users:delete"],[],["users:read"]),403,"PRIVILEGE_ESCALATION");
  checkError(()=>rbac.ensurePermissionChangesWithinAuthority([], ["users:delete"],["users:read"]),403,"PRIVILEGE_ESCALATION");
});

const superAdminRole = { _id: "super-admin-role", code: "super-admin" };

test("Chặn thao tác khi chỉ còn một super-admin hoạt động", async () => {
  const rules = loadRbac(async (filter) => {
    assert.deepEqual({ ...filter }, { status: "active", roles: superAdminRole._id });
    return 1;
  });

  await assert.rejects(
    rules.ensureNotLastSuperAdmin({ status: "active", roles: [superAdminRole] }),
    { status: 409, code: "LAST_SUPER_ADMIN" },
  );
});

test("Cho phép thao tác khi có hai super-admin hoạt động", async () => {
  await rbac.ensureNotLastSuperAdmin({ status: "active", roles: [superAdminRole] });
});

test("Bỏ qua kiểm tra số super-admin với tài khoản không thuộc phạm vi", async () => {
  const rules = loadRbac(async () => {
    assert.fail("Không cần đếm super-admin trong trường hợp này");
  });

  await rules.ensureNotLastSuperAdmin({ status: "locked", roles: [superAdminRole] });
  await rules.ensureNotLastSuperAdmin({ status: "active", roles: [{ code: "member" }] });
});

test("Middleware trả 400 với JSON sai cú pháp và 409 với email đã tồn tại", () => {
  const cases = [
    { error: { type: "entity.parse.failed" }, status: 400, code: "MALFORMED_JSON" },
    { error: { code: 11000, keyPattern: { email: 1 } }, status: 409, code: "EMAIL_ALREADY_EXISTS" },
  ];

  for (const { error, status, code } of cases) {
    let response;
    const res = {
      status(value) {
        assert.equal(value, status);
        return this;
      },
      json(body) {
        response = body;
      },
    };

    http.errorHandler(error, {}, res, () => assert.fail("Lỗi phải được xử lý tại đây"));
    assert.equal(response.error.code, code);
    assert.equal(typeof response.error.message, "string");
  }
});
