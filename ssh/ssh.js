const fs = require('fs');
const path = require('path');
const http = require('http');
const { Server } = require('ssh2');

const PORT = 2222;
const HOST = '0.0.0.0';
const LOGGER_HOST = '127.0.0.1';
const LOGGER_PORT = 4000;
const KEY_PATH = path.join(__dirname, 'host.key');

const COMMAND_OUTPUTS = {
  'whoami': 'root',
  'pwd': '/root',
  'id': 'uid=0(root) gid=0(root) groups=0(root)',
  'ls': 'Desktop  Documents  notes.txt',
  'uname -a': 'Linux remnant-node 5.15.0-91-generic #101-Ubuntu SMP x86_64 GNU/Linux',
  'cat notes.txt': 'Reminder: archive backup is on internal storage.',
  'cat /etc/passwd': 'root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin'
};

function sendEvent(ip, type, data) {
  try {
    const payload = JSON.stringify({
      time: new Date().toISOString(),
      source: 'ssh',
      ip: ip || 'unknown',
      type: type,
      data: data
    });

    const req = http.request({
      hostname: LOGGER_HOST,
      port: LOGGER_PORT,
      path: '/event',
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(payload),
        'x-logger-token': process.env.LOGGER_TOKEN || 'change-me'
      }
    });

    req.on('response', function (res) {
      if (res.statusCode >= 400) console.error('Logger rejected event:', res.statusCode);
      res.resume();
    });

    req.on('error', function () {
      // Ignore logger errors so the SSH server never crashes.
    });

    req.write(payload);
    req.end();
  } catch (err) {
    // Never crash on serialization or request errors.
  }
}

function normalizeIp(rawIp) {
  if (!rawIp) {
    return 'unknown';
  }
  return rawIp.replace(/^::ffff:/, '');
}

const hostKey = fs.readFileSync(KEY_PATH);

const server = new Server({ hostKeys: [hostKey] }, function (client, info) {
  const clientIp = normalizeIp(info && info.ip);
  let passwordAttempts = 0;
  let currentUser = 'root';

  client.on('authentication', function (ctx) {
    currentUser = ctx.username || 'root';

    if (ctx.method !== 'password') {
      return ctx.reject(['password']);
    }

    passwordAttempts += 1;
    const accepted = passwordAttempts >= 3;

    sendEvent(clientIp, 'ssh_login', {
      username: currentUser,
      password: ctx.password || '',
      attempt: passwordAttempts,
      success: accepted
    });

    if (accepted) {
      return ctx.accept();
    }

    return ctx.reject(['password']);
  });

  client.on('ready', function () {
    client.on('session', function (accept) {
      const session = accept();

      session.on('shell', function (acceptShell) {
        const stream = acceptShell();
        stream.write('Welcome to Ubuntu 22.04.4 LTS\r\n');

        stream.on('data', function (chunk) {
          const input = chunk.toString('utf8').replace(/\r?\n$/, '').trim();
          if (!input) {
            return;
          }

          sendEvent(clientIp, 'ssh_command', {
            username: currentUser,
            command: input
          });

          const output = Object.prototype.hasOwnProperty.call(COMMAND_OUTPUTS, input)
            ? COMMAND_OUTPUTS[input]
            : 'bash: ' + input.split(/\s+/)[0] + ': command not found';

          stream.write(output + '\r\n');
        });
      });

      session.on('exec', function (acceptExec, rejectExec, execInfo) {
        const stream = acceptExec();
        const cmd = (execInfo && execInfo.command ? execInfo.command : '').trim();

        if (cmd) {
          sendEvent(clientIp, 'ssh_command', {
            username: currentUser,
            command: cmd
          });
        }

        const output = Object.prototype.hasOwnProperty.call(COMMAND_OUTPUTS, cmd)
          ? COMMAND_OUTPUTS[cmd]
          : 'bash: ' + cmd.split(/\s+/)[0] + ': command not found';

        stream.write(output + '\r\n');
        stream.exit(0);
        stream.end();
      });
    });
  });

  client.on('error', function () {
    // Prevent unhandled client socket errors from crashing the server.
  });
});

server.on('error', function (err) {
  console.error('SSH server error:', err.message);
});

server.listen(PORT, HOST, function () {
  console.log('Fake SSH listening on ' + HOST + ':' + PORT);
});// C5 - Fake SSH (Team 2, Person 2) - port 2222, all interfaces, uses the ssh2 library
// TODO: create ssh/host.key once:  ssh-keygen -t rsa -b 2048 -f ssh/host.key -N ""   (not committed)
// TODO: per connection: reject first 2 passwords, accept the 3rd; POST an ssh_login event for every attempt
// TODO: fake shell with hard-coded outputs: whoami, pwd, id, ls, uname -a, cat notes.txt, cat /etc/passwd
//       unknown command -> "command not found"; POST an ssh_command event each time
// Never execute real commands.
