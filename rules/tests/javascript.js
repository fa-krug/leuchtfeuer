// Test cases for ../opengrep/javascript.yml (`opengrep test` / `semgrep --test`).
const cp = require('child_process');
const crypto = require('crypto');

function cases(user, el, https) {
  // ruleid: leuchtfeuer.js.eval
  eval(user);
  // ok: leuchtfeuer.js.eval
  eval("1 + 1");
  // ruleid: leuchtfeuer.js.eval
  setTimeout("render(" + user + ")", 100);
  // ruleid: leuchtfeuer.js.eval
  window.setInterval(`poll('${user}')`, 1000);
  // ok: leuchtfeuer.js.eval
  setTimeout(() => console.log(user), 100);
  // ok: leuchtfeuer.js.eval
  setTimeout(done, 10);
  // ok: leuchtfeuer.js.eval
  setInterval(this.tick, 1000);
  // A callback is a function, whatever strings its body or its arguments build.
  // ok: leuchtfeuer.js.eval
  setTimeout(() => { console.log(`hello ${user}`); }, 100);
  // ok: leuchtfeuer.js.eval
  setTimeout(() => console.log("hello " + user), 100);
  // ok: leuchtfeuer.js.eval
  setTimeout(async () => { await done(`hello ${user}`); }, 100);
  // ok: leuchtfeuer.js.eval
  window.setInterval(function () { console.log("hello " + user); }, 1000);
  // ok: leuchtfeuer.js.eval
  setTimeout(done.bind(null, `hello ${user}`), 100);
  // ruleid: leuchtfeuer.js.eval
  setTimeout("greet('" + user + "')", 100);
  // ruleid: leuchtfeuer.js.eval
  setTimeout(user + ".greet(" + el, 100);
  // ruleid: leuchtfeuer.js.eval
  setInterval("greet(" + user + "," + el, 100);
  setTimeout(() => {
    // ruleid: leuchtfeuer.js.eval
    eval(user);
  }, 100);

  // ruleid: leuchtfeuer.js.inner-html
  el.innerHTML = user;
  // ok: leuchtfeuer.js.inner-html
  el.innerHTML = "<b>static</b>";
  // ok: leuchtfeuer.js.inner-html
  el.textContent = user;
  // ruleid: leuchtfeuer.js.inner-html
  document.write(user);

  // ruleid: leuchtfeuer.js.child-process-injection
  cp.exec("ls " + user);
  // ruleid: leuchtfeuer.js.child-process-injection
  cp.execSync(`git log ${user}`);
  // ok: leuchtfeuer.js.child-process-injection
  cp.execFile("git", ["log", user]);

  // ruleid: leuchtfeuer.js.weak-hash
  crypto.createHash("md5").update(user).digest("hex");
  // ok: leuchtfeuer.js.weak-hash
  crypto.createHash("sha256").update(user).digest("hex");

  // ruleid: leuchtfeuer.js.tls-reject-unauthorized
  const agent = new https.Agent({ keepAlive: true, rejectUnauthorized: false });
  // ruleid: leuchtfeuer.js.tls-reject-unauthorized
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
  return agent;
}

module.exports = { cases };
