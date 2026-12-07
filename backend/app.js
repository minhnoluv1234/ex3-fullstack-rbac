require("dotenv").config();
const express = require("express");
const cors = require("cors");
const path = require("path");
const { authenticate } = require("./middleware/auth");
const { fail, errorHandler } = require("./utils/http");

const app = express();
app.disable("x-powered-by");
const origins = (process.env.CORS_ORIGINS || "http://127.0.0.1:5500,http://localhost:5500,http://localhost:3001")
  .split(",").map((x) => x.trim()).filter(Boolean);
app.use(cors({ origin: (origin, callback) => callback(null, !origin || origins.includes(origin)), methods: ["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"], allowedHeaders: ["Content-Type", "Authorization"] }));
app.use(express.json({ limit: "100kb" }));
app.use("/api/v1", require("./routes/auth"));
app.use("/api/v1/users", authenticate, require("./routes/users"));
app.use("/api/v1/roles", authenticate, require("./routes/roles"));
app.use("/api/v1/permissions", authenticate, require("./routes/permissions"));
// Có thể deploy Frontend chung một origin với Backend.
app.use(express.static(path.join(__dirname, "../frontend")));
app.use((req, res) => fail(404, "ENDPOINT_NOT_FOUND", "Không tìm thấy endpoint."));
app.use(errorHandler);
module.exports = app;
