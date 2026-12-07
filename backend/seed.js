require("dotenv").config();
const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");
const Permission = require("./models/Permission");
const Role = require("./models/Role");
const User = require("./models/User");

const descriptions = {
  "users:read": "Xem danh sách và chi tiết người dùng",
  "users:create": "Tạo người dùng",
  "users:update": "Sửa thông tin, khóa/mở khóa người dùng",
  "users:delete": "Xóa người dùng",
  "roles:read": "Xem vai trò và quyền của vai trò",
  "roles:create": "Tạo vai trò",
  "roles:update": "Sửa vai trò, thay bộ quyền của vai trò",
  "roles:delete": "Xóa vai trò",
  "roles:assign": "Gán / gỡ vai trò cho người dùng",
  "permissions:read": "Xem danh mục quyền",
};
const all = Object.keys(descriptions);
const roles = [
  { code: "super-admin", name: "Quản trị viên tối cao", permissions: all },
  { code: "user-manager", name: "Quản lý người dùng", permissions: ["users:read", "users:create", "users:update", "roles:read", "roles:assign", "permissions:read"] },
  { code: "auditor", name: "Kiểm toán viên", permissions: ["users:read", "roles:read", "permissions:read"] },
  { code: "member", name: "Thành viên", permissions: [] },
];
const accounts = [
  { prefix: "ADMIN", role: "super-admin", name: "Quản trị viên Demo" },
  { prefix: "MANAGER", role: "user-manager", name: "Quản lý Demo" },
  { prefix: "AUDITOR", role: "auditor", name: "Kiểm toán viên Demo" },
  { prefix: "MEMBER", role: "member", name: "Thành viên Demo" },
];

async function seed() {
  if (!process.env.MONGODB_URI) throw new Error("Thiếu MONGODB_URI");
  await mongoose.connect(process.env.MONGODB_URI);
  for (const [code, description] of Object.entries(descriptions)) {
    const [resource, action] = code.split(":");
    await Permission.updateOne({ code }, { $set: { description, resource, action } }, { upsert: true });
  }
  for (const role of roles) {
    // Không thay đổi quyền vai trò đã được seed: chủ động tránh reset nhầm cấu hình.
    await Role.updateOne({ code: role.code }, { $setOnInsert: { ...role, isSystem: true } }, { upsert: true });
  }
  for (const account of accounts) {
    const email = process.env[`SEED_${account.prefix}_EMAIL`];
    const password = process.env[`SEED_${account.prefix}_PASSWORD`];
    if (!email || !password) continue;
    if (!/^(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,}$/.test(password)) {
      throw new Error(`Mật khẩu seed ${account.prefix} chưa đạt độ mạnh yêu cầu.`);
    }
    const role = await Role.findOne({ code: account.role });
    const found = await User.findOne({ email: email.toLowerCase() });
    if (!found) {
      await User.create({ email: email.toLowerCase(), fullName: process.env[`SEED_${account.prefix}_NAME`] || account.name,
        passwordHash: await bcrypt.hash(password, 12), roles: [role.id] });
      console.log(`Tạo tài khoản ${account.role}: ${email}`);
    } else {
      console.log(`Giữ nguyên tài khoản đã tồn tại: ${email}`);
    }
  }
  console.log("Seed hoàn tất.");
  await mongoose.disconnect();
}
seed().catch((error) => { console.error(error); process.exit(1); });
