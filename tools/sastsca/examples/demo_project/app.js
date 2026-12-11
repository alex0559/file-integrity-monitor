// Учебный пример для правил JavaScript
const token = "ghp_1234567890abcdef";   // JS001

function run(code) {
  return eval(code);                     // JS002
}

function render(payload) {
  document.getElementById("out").innerHTML = payload;  // JS003
}

function hash(value) {
  return require("crypto").createHash("md5").update(value).digest("hex"); // JS004
}
