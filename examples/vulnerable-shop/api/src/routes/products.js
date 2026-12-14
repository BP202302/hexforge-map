const express = require("express");
const { exec } = require("child_process");
const multer = require("multer");
const path = require("path");

const router = express.Router();
const upload = multer({ dest: "uploads/" });

router.get("/", (req, res) => res.json([]));
router.get("/:id/image", (req, res) => {
  res.sendFile(path.join(__dirname, "../../images", req.params.id));
});
router.post("/", upload.single("photo"), (req, res) => {
  exec(`convert uploads/${req.file.filename} -resize 400x400 public/${req.body.name}.png`);
  res.status(201).end();
});
router.put("/:id", (req, res) => res.status(204).end());

module.exports = router;
