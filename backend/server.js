require("dotenv").config();
const mongoose = require("mongoose");
const app = require("./app");

async function start() {
  if (!process.env.MONGODB_URI) throw new Error("Thiếu MONGODB_URI trong .env");
  if (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32) throw new Error("JWT_SECRET cần ít nhất 32 ký tự.");
  await mongoose.connect(process.env.MONGODB_URI);
  const port = Number(process.env.PORT || 3001);
  app.listen(port, () => console.log(`RBAC: http://localhost:${port}`));
}
start().catch((error) => { console.error("Không thể khởi động server:", error.message); process.exit(1); });
