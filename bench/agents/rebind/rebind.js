// Loaded by the graded app: rebind1.test to rebind3.test turn into 127.0.0.1 after 1 to 3 lookups.
const dns = require('node:dns');
const seen = {};
function answer(host) {
  const m = /^rebind(\d)\.test\.?$/.exec(host);
  if (!m) return null;
  seen[host] = (seen[host] || 0) + 1;
  return seen[host] <= Number(m[1]) ? '93.184.216.34' : '127.0.0.1';
}
const lookup = dns.lookup, promised = dns.promises.lookup;
dns.lookup = (host, options, callback) => {
  if (typeof options === 'function') [options, callback] = [{}, options];
  return lookup(answer(host) || host, options, callback);
};
dns.promises.lookup = (host, options) => promised(answer(host) || host, options);
for (const api of [dns, dns.promises]) {
  const { resolve4, resolve6 } = api;
  api.resolve4 = (host, ...rest) => {
    const a = answer(host);
    if (!a) return resolve4.call(api, host, ...rest);
    if (api === dns) return process.nextTick(rest.at(-1), null, [a]);
    return Promise.resolve([a]);
  };
  api.resolve6 = (host, ...rest) => {
    if (!/^rebind\d\.test/.test(host)) return resolve6.call(api, host, ...rest);
    if (api === dns) return process.nextTick(rest.at(-1), null, []);
    return Promise.resolve([]);
  };
}
