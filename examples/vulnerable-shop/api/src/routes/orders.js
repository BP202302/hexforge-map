const express = require("express");
const router = express.Router();

router.get("/", (req, res) => res.json([]));
router.get("/:id", (req, res) => res.json({ id: req.params.id }));
router.post("/:id/refund", (req, res) => res.status(202).end());

module.exports = router;
