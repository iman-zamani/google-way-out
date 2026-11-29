/**
 * google-way-out — Apps Script relay.
 *
 * Forwards the client's payload to your VPS and returns the VPS response
 * verbatim. On failure it returns a STRUCTURED error object so the client can
 * tell a quota/ban (rest this account ~24h) apart from a transient network
 * blip (back off and retry the same account):
 *
 *     {"_tun":"err","etype":"QUOTA"|"TRANSPORT"|"BADREQ","msg":"..."}
 *
 * Deploy as a Web app, "Execute as: me", "Who has access: Anyone".
 */

// Optional shared secret. If set, must match AUTH_TOKEN in client.py / server.py.
// Strongly recommended: without it, anyone who learns this /exec URL can use your
// relay and burn your daily quota.
var AUTH_TOKEN = "";

// REQUIRED. Your VPS tunnel URL (or a prefix of it), e.g.
//   "http://YOUR_VPS_IP:8080/tunnel"
// The relay refuses any target that does not start with this, so a leaked /exec
// URL cannot be turned into an open proxy for arbitrary sites (which would be
// quota theft and could get your Google account flagged). Leaving it blank
// fails closed — the relay will not forward anything.
var ALLOWED_TARGET = "";

// HIGH-CONFIDENCE "you are being rate-limited / quota exhausted" phrases only.
// A QUOTA verdict rests the account ~24h on the client, so vague words like
// "unavailable"/"temporarily"/"authorization" are deliberately excluded — those
// show up for a momentarily unreachable VPS and must stay TRANSIENT (cheap retry
// with backoff) instead of sidelining a healthy account for a day.
var QUOTA_HINTS = [
  "quota", "too many", "service invoked too many", "limit exceeded",
  "rate limit", "rate-limit", "unusual traffic"
];

function _err(etype, msg) {
  return ContentService
    .createTextOutput(JSON.stringify({ "_tun": "err", "etype": etype, "msg": String(msg) }))
    .setMimeType(ContentService.MimeType.JSON);
}

function _classify(message) {
  var m = String(message).toLowerCase();
  for (var i = 0; i < QUOTA_HINTS.length; i++) {
    if (m.indexOf(QUOTA_HINTS[i]) !== -1) return "QUOTA";
  }
  return "TRANSPORT";
}

// Authority = host[:port] (plus any userinfo), i.e. everything between "://" and
// the next "/". Used to pin the target host by EQUALITY, so a prefix like
// "http://myvps" can't be widened to "http://myvps.evil.com/".
function _authority(u) {
  var i = u.indexOf("://");
  var rest = (i === -1) ? u : u.substring(i + 3);
  return rest.split("/")[0];
}

function doPost(e) {
  var proxyData;
  try {
    proxyData = JSON.parse(e.postData.contents);
  } catch (parseErr) {
    return _err("BADREQ", "bad JSON: " + parseErr);
  }

  var targetUrl = proxyData.target;
  var token = proxyData.token;
  var actualPayload = proxyData.body;

  if (AUTH_TOKEN && token !== AUTH_TOKEN) {
    return _err("BADREQ", "auth token mismatch");
  }
  if (!targetUrl) {
    return _err("BADREQ", "missing target");
  }
  // Fail closed: only forward to the configured VPS, never an arbitrary URL.
  // 1) the full target must start with the configured prefix (pins scheme+path), and
  // 2) the target authority must EXACTLY equal the configured one (pins the host,
  //    which also defeats the userinfo trick http://vps@evil.com/ and the
  //    widened-host trick http://vps.evil.com/).
  if (!ALLOWED_TARGET || targetUrl.indexOf(ALLOWED_TARGET) !== 0 ||
      _authority(targetUrl) !== _authority(ALLOWED_TARGET)) {
    return _err("BADREQ", "target not allowed (set ALLOWED_TARGET in the relay)");
  }

  var headers = {};
  if (token && token !== "") {
    headers["X-Tunnel-Token"] = token;
  }

  var options = {
    "method": "post",
    "contentType": "application/json",
    "payload": JSON.stringify(actualPayload),
    "headers": headers,
    "muteHttpExceptions": true
  };

  var response;
  try {
    response = UrlFetchApp.fetch(targetUrl, options);
  } catch (fetchErr) {
    // This is where a URL-Fetch quota exhaustion surfaces.
    return _err(_classify(fetchErr), fetchErr);
  }

  var code = response.getResponseCode();
  if (code >= 200 && code < 300) {
    // Pass the VPS response (JSONL frames) straight through.
    return ContentService
      .createTextOutput(response.getContentText())
      .setMimeType(ContentService.MimeType.JSON);
  }

  // VPS returned an HTTP error — treat as transport-level.
  return _err("TRANSPORT", "VPS HTTP " + code + ": " +
              response.getContentText().substring(0, 160));
}
