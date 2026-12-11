'use strict';

require('dotenv').config();
const bcrypt = require('bcrypt');
const { connect, disconnect } = require('../web/db');
const User = require('../web/models/User');
const Item = require('../web/models/Item');

function cookieHeader(response) {
  const setCookies = typeof response.headers.getSetCookie === 'function'
    ? response.headers.getSetCookie()
    : [response.headers.get('set-cookie')].filter(Boolean);
  return setCookies.map(value => value.split(';')[0]).filter(Boolean).join('; ');
}

async function main() {
  await connect();
  const baseUrl = process.env.TEST_BASE_URL || 'http://127.0.0.1:8080';
  const username = `atest_${Date.now().toString().slice(-8)}`;
  const email = `${username}@example.test`;
  const password = 'AccessTest!2026';

  let item = await Item.findOne({ access: 'restricted' }).select('_id title').lean();
  if (!item) throw new Error('No restricted item found. Run npm run seed first.');

  await User.deleteOne({ username });
  const user = await User.create({
    username,
    email,
    passwordHash: await bcrypt.hash(password, 4),
  });

  try {
    const loginPage = await fetch(`${baseUrl}/login`);
    const cookie = cookieHeader(loginPage);
    if (!cookie) throw new Error('Login did not set a session cookie.');
    const html = await loginPage.text();
    const csrf = html.match(/name="_csrf" value="([a-f0-9]+)"/)?.[1];
    if (!csrf) throw new Error('Login page did not expose a CSRF token.');

    const body = new URLSearchParams({
      _csrf: csrf,
      username,
      password,
      next: `/access/request?item=${item._id}`,
    });
    const loginResponse = await fetch(`${baseUrl}/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', cookie },
      body,
      redirect: 'manual',
    });

    const sessionCookie = cookieHeader(loginResponse) || cookie;
    if (loginResponse.status >= 400) {
      const loginError = await loginResponse.text();
      const title = loginError.match(/<h1[^>]*>(.*?)<\/h1>/i)?.[1]?.replace(/<[^>]*>/g, '') || 'Unknown';
      throw new Error(`Login failed with HTTP ${loginResponse.status}: ${title}`);
    }

    const accessResponse = await fetch(`${baseUrl}/access/request?item=${item._id}`, {
      headers: { cookie: sessionCookie },
      redirect: 'manual',
    });
    const accessHtml = await accessResponse.text();
    if (accessResponse.status !== 200) throw new Error(`Access request returned HTTP ${accessResponse.status}`);
    if (accessResponse.headers.get('location')) throw new Error('Access request redirected instead of rendering the form');
    if (!accessHtml.includes(`value="${username}"`) || !accessHtml.includes(`value="${email}"`)) {
      throw new Error('Access request form was not prefilled from the signed-in account');
    }

    console.log(`PASS: signed-in access request returned 200 for restricted item ${item._id}`);
  } finally {
    await User.deleteOne({ _id: user._id });
  }
}

main()
  .catch(error => { console.error(`FAIL: ${error.message}`); process.exitCode = 1; })
  .finally(() => disconnect().catch(() => {}));
