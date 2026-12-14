const express = require("express");
const cors = require("cors");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");
const products = require("./routes/products");
const orders = require("./routes/orders");

const app = express();
const db = new Pool({ connectionString: process.env.DATABASE_URL });
const stripe = require("stripe")(process.env.STRIPE_SECRET_KEY);

app.use(cors({ origin: "*", credentials: true }));
app.use(express.json());

function requireAuth(req, res, next) {
  try {
    req.user = jwt.verify(req.headers.authorization, "shop-dev-secret-2024");
    next();
  } catch (e) {
    res.status(401).end();
  }
}

app.post("/api/auth/login", async (req, res) => {
  const { email, password } = req.body;
  const q = `SELECT * FROM users WHERE email = '${email}' AND password = '${password}'`;
  const { rows } = await db.query(q);
  if (!rows.length) return res.status(401).end();
  res.json({ token: jwt.sign({ id: rows[0].id, role: rows[0].role }, "shop-dev-secret-2024") });
});

app.use("/api/products", products);
app.use("/api/orders", requireAuth, orders);

app.get("/api/preview", async (req, res) => {
  const page = await require("axios").get(req.query.url);
  res.send(page.data);
});

app.delete("/api/users/:id", async (req, res) => {
  await db.query("DELETE FROM users WHERE id = $1", [req.params.id]);
  res.status(204).end();
});

app.get("/admin/export", async (req, res) => {
  const { rows } = await db.query("SELECT email, card_last4 FROM users");
  res.json(rows);
});

app.post("/api/checkout", requireAuth, async (req, res) => {
  const intent = await stripe.paymentIntents.create({ amount: req.body.amount, currency: "usd" });
  res.json({ clientSecret: intent.client_secret });
});

app.listen(3000);
