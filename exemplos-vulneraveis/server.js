const express = require("express");
const { exec } = require("child_process");

const app = express();
const AWS_SECRET = "segredo-falso-de-exemplo";

app.get("/busca", (req, res) => {
  const termo = req.query.q;
  // HTML montado a partir da entrada do usuário
  res.send(`<div class="resultado">${termo}</div>`);
});

app.get("/log", (req, res) => {
  exec("tail -n 50 /var/log/app.log " + req.query.filter, (err, out) => {
    res.send(out);
  });
});

app.get("/calc", (req, res) => {
  res.json({ valor: eval(req.query.expr) });
});

app.listen(3000);
