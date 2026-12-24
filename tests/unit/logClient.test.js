const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const LogClient = require('../../src/api/logClient');
const { LogApiError } = LogClient;

// A stand-in tenant: a real HTTP server on loopback, so the client is exercised
// through its whole interface (request, headers, parsing, errors).
async function withTenant(handler, run, clientOptions = {}) {
  const server = http.createServer(handler);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const client = new LogClient({
    origin: `http://127.0.0.1:${server.address().port}`,
    lookup: () => {},
    apiKey: 'key-id',
    apiSecret: 'secret',
    transport: http,
    ...clientOptions
  });
  try {
    return await run(client);
  } finally {
    client.destroy();
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }
}

function respond(status, body, headers = {}) {
  return (_req, res) => {
    res.writeHead(status, headers);
    res.end(typeof body === 'string' ? body : JSON.stringify(body));
  };
}

async function failure(promise) {
  try {
    await promise;
  } catch (error) {
    return error;
  }
  throw new Error('expected the request to fail');
}

test('tail returns parsed logs and rate limit, sending the API key headers', async () => {
  let seen;
  const result = await withTenant((req, res) => {
    seen = { url: req.url, key: req.headers['x-api-key'], secret: req.headers['x-api-secret'] };
    respond(200, { result: [{ payload: 'hello' }], pagedResultsCookie: 'next' }, {
      'x-ratelimit-limit': '60', 'x-ratelimit-remaining': '59', 'x-ratelimit-reset': '1700000000'
    })(req, res);
  }, (client) => client.tail('am-everything,idm-everything', 'cookie 1'));

  assert.deepEqual(seen, {
    url: '/monitoring/logs/tail?source=am-everything%2Cidm-everything&_pagedResultsCookie=cookie%201',
    key: 'key-id',
    secret: 'secret'
  });
  assert.deepEqual(result.data, { result: [{ payload: 'hello' }], pagedResultsCookie: 'next' });
  assert.deepEqual(result.rateLimit, { limit: 60, remaining: 59, reset: 1700000000 });
});

test('rejected credentials fail as an unauthorized LogApiError with a readable message', async () => {
  const error = await failure(withTenant(respond(401, { message: 'no' }), (client) => client.testConnection()));

  assert.ok(error instanceof LogApiError);
  assert.ok(error instanceof Error);
  assert.equal(error.kind, 'unauthorized');
  assert.equal(error.statusCode, 401);
  assert.equal(error.message, 'Invalid API key or secret (401 Unauthorized)');
});

test('rate limiting fails as rate_limited and carries retryAfter and the rate limit', async () => {
  const error = await failure(withTenant(
    respond(429, { message: 'slow down' }, { 'retry-after': '17', 'x-ratelimit-limit': '60', 'x-ratelimit-remaining': '0', 'x-ratelimit-reset': '1700000000' }),
    (client) => client.tail('am-everything')
  ));

  assert.equal(error.kind, 'rate_limited');
  assert.equal(error.retryAfter, 17);
  assert.deepEqual(error.rateLimit, { limit: 60, remaining: 0, reset: 1700000000 });
  assert.match(error.message, /17s/);
});

test('each HTTP failure class has its own kind', async () => {
  const cases = [
    [403, 'forbidden', /403 Forbidden/],
    [404, 'not_found', /check tenant URL/],
    [400, 'bad_request', /API error 400: .*Invalid filter/],
    [502, 'unavailable', /502 Bad Gateway/],
    [503, 'unavailable', /503 Service Unavailable/],
    [500, 'unavailable', /500 Server Error/]
  ];
  for (const [status, kind, message] of cases) {
    const error = await failure(withTenant(respond(status, { message: 'Invalid filter' }), (client) => client.query({ source: 'am-everything' })));
    assert.equal(error.kind, kind, `status ${status}`);
    assert.equal(error.statusCode, status);
    assert.match(error.message, message);
  }
});

test('a successful response that is not JSON fails as invalid_response', async () => {
  const error = await failure(withTenant(respond(200, '<html>Welcome</html>'), (client) => client.testConnection()));

  assert.equal(error.kind, 'invalid_response');
  assert.match(error.message, /check the tenant URL/);
});

test('an unreachable tenant fails as a network error', async () => {
  const server = http.createServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  await new Promise((resolve) => server.close(resolve));

  const client = new LogClient({ origin: `http://127.0.0.1:${port}`, lookup: () => {}, apiKey: 'k', apiSecret: 's', transport: http });
  const error = await failure(client.testConnection());
  client.destroy();

  assert.equal(error.kind, 'network');
  assert.ok(error.message);
});

test('aborting an in-flight request fails as aborted', async () => {
  const controller = new AbortController();
  const error = await failure(withTenant(
    () => { controller.abort(); },
    (client) => client.tail('am-everything', null, controller.signal)
  ));

  assert.equal(error.kind, 'aborted');
});

test('a tenant that never answers fails as a timeout', async () => {
  const error = await failure(withTenant(() => {}, (client) => client.testConnection(), { timeoutMs: 30 }));

  assert.equal(error.kind, 'timeout');
  assert.equal(error.message, 'Request timeout');
});

test('history query sends only the filters that were given', async () => {
  let url;
  await withTenant((req, res) => {
    url = req.url;
    respond(200, { result: [] })(req, res);
  }, (client) => client.query({ source: 'am-access', beginTime: '2026-01-01T00:00:00Z', endTime: '2026-01-01T06:00:00Z', cookie: 'page-2' }));

  assert.equal(url, '/monitoring/logs?source=am-access&beginTime=2026-01-01T00%3A00%3A00Z&endTime=2026-01-01T06%3A00%3A00Z&_pagedResultsCookie=page-2');
});

// The filter below is the form the AIC docs give for finding every entry of a
// transaction, including large entries that were split into plaintext.
async function queryUrl(params) {
  let url;
  await withTenant((req, res) => {
    url = new URL(req.url, 'http://tenant');
    respond(200, { result: [] })(req, res);
  }, (client) => client.query({ source: 'am-everything,idm-everything', ...params }));
  return url;
}

test('searching by transaction ID follows the whole request, not just one event index', async () => {
  const url = await queryUrl({ transactionId: 'cf2a721c-9cec-4224-bdd1-3a33e1f8ed56/4' });

  assert.equal(url.searchParams.get('transactionId'), null);
  assert.equal(
    url.searchParams.get('_queryFilter'),
    '/payload/transactionId co "cf2a721c-9cec-4224-bdd1-3a33e1f8ed56" or /payload co "cf2a721c-9cec-4224-bdd1-3a33e1f8ed56"'
  );
});

test('a transaction search is combined with the caller\'s own filter', async () => {
  const url = await queryUrl({ transactionId: 'abc-12345/0', queryFilter: '/payload/level eq "ERROR"' });

  assert.equal(
    url.searchParams.get('_queryFilter'),
    '(/payload/level eq "ERROR") and (/payload/transactionId co "abc-12345" or /payload co "abc-12345")'
  );
});

test('a transaction ID that could break out of the filter is refused without calling the tenant', async () => {
  let called = false;
  const error = await failure(withTenant(
    (req, res) => { called = true; respond(200, { result: [] })(req, res); },
    (client) => client.query({ source: 'am-everything', transactionId: 'abc" or /payload pr or "' })
  ));

  assert.equal(error.kind, 'bad_request');
  assert.match(error.message, /transaction ID/i);
  assert.equal(called, false);
});

test('a transaction ID too short to identify one request is refused', async () => {
  const error = await failure(withTenant(respond(200, { result: [] }), (client) => client.query({ source: 'am-everything', transactionId: 'a/0' })));
  assert.equal(error.kind, 'bad_request');
});

test('a caller-supplied transaction ID with unusual characters is still searchable', async () => {
  const url = await queryUrl({ transactionId: 'd4f9+a= b7c2/1' });
  assert.equal(url.searchParams.get('_queryFilter'), '/payload/transactionId co "d4f9+a= b7c2" or /payload co "d4f9+a= b7c2"');
});

test('an unparseable end time is refused even without a begin time', async () => {
  const error = await failure(withTenant(respond(200, { result: [] }), (client) => client.query({ source: 'am-everything', endTime: 'yesterday-ish' })));
  assert.equal(error.kind, 'bad_request');
  assert.match(error.message, /ISO 8601/);
});

test('a history window longer than the 24 hours AIC allows is refused with an explanation', async () => {
  let called = false;
  const error = await failure(withTenant(
    (req, res) => { called = true; respond(200, { result: [] })(req, res); },
    (client) => client.query({ source: 'am-everything', beginTime: '2026-01-01T00:00:00Z', endTime: '2026-01-02T00:00:01Z' })
  ));

  assert.equal(error.kind, 'bad_request');
  assert.match(error.message, /24 hours/);
  assert.equal(called, false);

  const url = await queryUrl({ beginTime: '2026-01-01T00:00:00Z', endTime: '2026-01-02T00:00:00Z' });
  assert.equal(url.searchParams.get('beginTime'), '2026-01-01T00:00:00Z');
});

test('without Retry-After, a rate limit waits until the documented reset time', async () => {
  const reset = Math.floor(Date.now() / 1000) + 20;
  const error = await failure(withTenant(
    respond(429, {}, { 'x-ratelimit-limit': '60', 'x-ratelimit-remaining': '0', 'x-ratelimit-reset': String(reset) }),
    (client) => client.tail('am-everything')
  ));

  assert.ok(error.retryAfter >= 19 && error.retryAfter <= 21, `retryAfter was ${error.retryAfter}`);
});

test('a rate limit with no usable headers waits a full minute', async () => {
  const error = await failure(withTenant(respond(429, {}), (client) => client.tail('am-everything')));
  assert.equal(error.retryAfter, 60);
});

test('requests name the viewer, so its own log requests can be told apart in the audit log', async () => {
  let userAgent;
  await withTenant((req, res) => { userAgent = req.headers['user-agent']; respond(200, { result: [] })(req, res); },
    (client) => client.tail('am-everything', null));

  assert.match(userAgent, /^aic-sentinel\/\d{13}-[0-9a-f]{16}-[0-9a-f]{64}$/);
});

test('a journey is searched by its tracking ID and by the requests that belong to it', async () => {
  const byTracking = await queryUrl({ trackingId: '6e937e64-7fec-4a38-afaa-8321d91728f5-381079' });
  const byRequests = await queryUrl({ transactionIds: ['abc-request-1/0/0', 'abc-request-2', 'abc-request-1'] });

  assert.equal(byTracking.searchParams.get('_queryFilter'), '/payload/trackingIds eq "6e937e64-7fec-4a38-afaa-8321d91728f5-381079"');
  assert.equal(byRequests.searchParams.get('_queryFilter'),
    '/payload/transactionId co "abc-request-1" or /payload/transactionId co "abc-request-2"');
});

test('a tracking ID that could break out of the filter is refused', async () => {
  const error = await failure(queryUrl({ trackingId: 'x" or /payload co "' }));

  assert.equal(error.kind, 'bad_request');
});
