const express = require("express");
const app = express();

app.get("/calc", (req, res) => {
  const expr = req.query.expr;
  const cleaned = expr.trim();
  res.send(String(eval(cleaned)));
});

app.get("/safe", (req, res) => {
  res.send(String(eval("1 + 1")));
});

app.listen(3000);
