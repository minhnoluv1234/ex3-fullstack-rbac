const express = require("express");
const Permission = require("../models/Permission");
const { requirePermission } = require("../middleware/auth");
const { fail, detail, permissionDTO } = require("../utils/http");
const router = express.Router();

router.get("/", requirePermission("permissions:read"), async (req, res) => {
  const keys = Object.keys(req.query);
  if (keys.some((key) => key !== "resource") || (req.query.resource !== undefined &&
      (typeof req.query.resource !== "string"))) {
    fail(400, "INVALID_QUERY_PARAMETER", "Tham số truy vấn không hợp lệ.", [detail("resource", "INVALID_VALUE", "resource phải là chuỗi.")]);
  }
  const filter = req.query.resource ? { resource: req.query.resource } : {};
  const permissions = await Permission.find(filter).sort({ resource: 1, code: 1 });
  res.json({ data: permissions.map(permissionDTO), meta: { totalItems: permissions.length } });
});

module.exports = router;
