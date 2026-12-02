const express = require("express");
const { exec } = require("child_process");

const app = express();
const dbPassword = "Sup3rS3cretPassw0rd!";

app.get("/ping", (req, res) => {
  exec("ping -c 1 " + req.query.host, (err, out) => res.send(out));
});

app.get("/calc", (req, res) => {
  res.send(String(eval(req.query.expr)));
});

app.get("/redirect", (req, res) => res.redirect(req.query.url));

app.get("/hello", (req, res) => res.send("<h1>Hello " + req.query.name + "</h1>"));

app.listen(3000);
