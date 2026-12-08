"""
fetch_publicprocurement_be.py

Detects genuinely new DriveLock/idgard-relevant tenders on
publicprocurement.be (Belgium's national e-procurement platform, operated by
BOSA/FOD BOSA - "Federale Overheidsdienst Beleid en Ondersteuning" -
publishing the official "Bulletin des Adjudications"/"Bulletin der
Aanbestedingen", BDA/BDA), dedupes against the existing master dataset, and
shapes new records into the same schema used for the other sources
(ted_shaped_final.json), tagged with "source": "publicprocurement.be".

SCOPE NOTE (read first): this source only clears this codebase's
anonymous-HTTP hard rule under an EXPLICIT, user-approved exception. The
platform's public search API sits behind a Keycloak OAuth2
"client_credentials" exchange - but the client_id AND client_secret for this
specific flow are PUBLIC, NON-SECRET values, shipped in plain text inside the
SPA's own `env.config.js` file, served to every anonymous visitor with no
login/registration/account of any kind (see below - independently
re-discovered and live-verified in this build, not copied from the earlier
diligence pass without checking). The user explicitly approved this pattern
("Im Rahmen - bauen") as NOT constituting a "login" under the project's hard
rule, reasoning it is functionally equivalent to a public API key embedded in
a web page. This fetcher performs exactly that exchange with plain
urllib.request - no browser, no human credentials, no developer registration
portal.

How this was re-discovered, live, 2026-11-03 (every step independently
verified in this build, not trusted from the prior diligence pass):

1. https://www.publicprocurement.be/ returns HTTP 200 directly (no redirect
   needed) - a Vue/Vite SPA shell ("BOSA - eProcurement" title), confirmed by
   its own <script> tags: `<script src="/env.config.js"></script>` loaded
   BEFORE the hashed Vite bundle (`/assets/public-<hash>.js`), exactly the
   "env.config.js-style externalized runtime config" pattern this build was
   asked to look for.

2. GET /env.config.js (plain anonymous GET, no auth) returns a small, 100%
   unminified JS file that assigns `document.envConfig = {...}` with EVERY
   VITE_* variable baked in as plain object properties, INCLUDING:
     VITE_AUTH_URL = "https://www.publicprocurement.be/auth"
     VITE_AUTH_REALM = "supplier"
     VITE_AUTH_CLIENTID = "frontend-public"
     VITE_AUTH_CLIENTSECRET = "dOgiVdH2CdB7sfwunDgWQ6FY4hkVAZTPUGGj4gcAtAw"
     VITE_SEARCH_API_ENDPOINT = "https://www.publicprocurement.be/api/sea/"
   This is the single most direct confirmation possible of the earlier
   diligence's claim - the secret is handed to literally anyone who requests
   this one static file, no JS execution or bundle-reversing even required
   to find it (the hashed bundle, `/assets/public-<hash>.js` plus the large
   shared chunk `/assets/700-<hash>.js`, ~4.8MB minified, were ALSO
   downloaded and grepped in this build to confirm how the token endpoint
   URL is actually constructed client-side and to find the real search
   endpoint's request/response shape - see below - but the credentials
   themselves were already fully exposed by env.config.js alone).

3. Keycloak token endpoint (constructed by the app itself, found in the
   large JS chunk's own `Be(e)` token-fetch helper): the realm-scoped
   OpenID-Connect token endpoint, NOT the legacy `/auth/realms/...` double
   prefix some older Keycloak docs use, but with `/auth` already included in
   VITE_AUTH_URL itself:
     POST https://www.publicprocurement.be/auth/realms/supplier/protocol/openid-connect/token
     Body (form-encoded): grant_type=client_credentials&scope=openid
     Auth: HTTP Basic, base64("frontend-public:dOgiVdH2CdB7sfwunDgWQ6FY4hkVAZTPUGGj4gcAtAw")
   (the app's own code builds this with `Authorization: Basic `+btoa(id+":"+
   secret), replicated here with Python's own base64 module - NOT the
   client_id/client_secret-in-body form, to match the real client exactly,
   though a live test in this build confirmed the body-form variant ALSO
   works, Keycloak accepts either for a public client_credentials client).
   Live-confirmed HTTP 200, real signed RS256 JWT returned, `exp`-`iat` =
   3600 seconds (1 hour) token lifetime, scope "openid profile email",
   `azp`/`clientId` = "frontend-public", NO `aud` claim on the access token
   itself (only the companion id_token has one) - this fetcher does not
   depend on an audience claim being present.

4. THE ONE REAL SURPRISE OF THIS BUILD, found only by live trial-and-error,
   NOT mentioned in the original diligence and NOT visible from reading the
   JS alone: calling the real search endpoint with a valid bearer token
   STILL returned a bare `HTTP 400 Bad Request` with a completely EMPTY
   response body (Content-Length: 0, no JSON error, no text at all) no
   matter what request body shape was tried (full field set matching the
   client's own `V0.getPublications()` call exactly, empty `{}`, GET instead
   of POST, different Accept-Language values, adding Origin/Referer/
   sec-fetch-*/sec-ch-ua headers to look like a real browser tab - ALL of
   these still produced the same empty 400). The actual cause, found by
   bisecting headers one at a time against a KNOWN-GOOD full-browser-header
   request that worked: a single custom header, `BelGov-Trace-Id: <any
   value>` (the app's own request interceptor generates a random one per
   request, e.g. via `crypto.randomUUID()`-equivalent, and the API gateway
   evidently treats its total ABSENCE as a malformed request, hard-rejecting
   it before reaching the real backend/returning any error detail at all -
   confirmed live: the SAME minimal request that got a blank 400 without
   this header got a clean 200 with real JSON data the instant an arbitrary
   UUID string was added as this one header's value, repeated 3x for
   stability, no browser fingerprinting headers needed at all once this one
   header is present). This is a required APPLICATION header (effectively a
   second, trivial anti-malformed-request check, not a real WAF/bot-
   detection signal to evade) - NOT a bot-detection/WAF bypass requiring a
   realistic User-Agent or browser fingerprint; a bare Python urllib request
   with no User-Agent at all, sending only `Authorization`, `Content-Type:
   application/json`, and this one `BelGov-Trace-Id` header, works cleanly
   and repeatably. This fetcher sends a fresh random UUID4 string as this
   header's value on every request (matching what the real app does,
   though the exact value does not appear to be validated beyond "present
   and non-empty" - not exhaustively confirmed, but every value tried
   worked).

5. The real search endpoint and its request/response shape (from the large
   JS chunk's own `V0.getPublications()` method, cross-checked against live
   responses):
     POST https://www.publicprocurement.be/api/sea/search/publications
     Body (JSON): {"terms": <string|null>, "publicationDateFrom":
       "YYYY-MM-DD", "publicationDateTo": "YYYY-MM-DD", "page": <1-based
       int>, "pageSize": <int, live-confirmed up to at least 500>, plus
       several other optional filter fields this fetcher does not use -
       cpvCodes/nutsCodes/natures/organisationIds/etc. - all left unset}
     Response (JSON): {"publications": [...], "totalCount": <int>,
       "filters": {...}}
   Live-confirmed: an entirely unfiltered query (`{"page":1,"pageSize":1}`)
   against the LIVE production system on 2026-11-03 reports a total archive
   of 294,463 publications; results are returned in reverse-chronological
   order by `publicationDate` by default (confirmed by inspecting the first
   and last rows of a 500-row page - no explicit "order" parameter needed
   for this fetcher's purposes, so none is sent).

   IMPORTANT, live-confirmed, SIGNIFICANTLY affects this fetcher's design:
   the `terms` parameter is NOT a phrase/exact-substring search the way
   e.g. etenders.gov.ie's `quickSearchText` or pmp.b2g.etat.lu's client-side
   filtering behave - it appears to do a loose, per-TOKEN match across
   title/description/CPV-description text in multiple languages (e.g.
   `terms:"software"` alone returned a totalCount of 17,034 historical hits
   including titles that merely contain "software" as a substring inside
   an unrelated Dutch/French/German compound word; far more strikingly,
   `terms:"Port Control"` - a two-word KEYWORDS phrase that should be rare -
   returned a totalCount of 49,299, roughly a sixth of the ENTIRE archive,
   because "port"/"control" are evidently common generic tokens in Belgian
   public-works and IT-services titles independent of each other). This
   means the server-side `terms` filter is only usable here as a cheap
   pre-narrowing step, never as the actual precision filter - exactly the
   same "broad fetch, precise client-side regex after" philosophy already
   used by every other source in this codebase, but MORE necessary here
   than anywhere else so far, since the server's own match is unusually
   loose rather than merely "no filter available at all" (like LU/pmp).
   KEYWORD_PATTERN (the same word-boundary, case-insensitive regex used by
   every sibling fetcher) is applied to the full combined title+description
   text (across ALL authored languages per publication, not just one) of
   every row returned by the loose server-side search, and ONLY rows that
   genuinely contain one of the real KEYWORDS phrases survive into the
   output - the large loose totalCounts above are NOT reported as "hits"
   anywhere in this fetcher's own output, only in this docstring/the build
   log, for honesty about what the platform's own search actually does.

6. Pagination/request-volume reality check, live-measured in this build: for
   the DAILY run's tiny --days window (default 3), even the loosest KEYWORDS
   entries cannot plausibly exceed roughly (days * platform-wide daily
   publication volume), which was live-measured at ~314 new publications on
   a single recent day and ~1,377 over the most recent 7 days platform-wide
   ACROSS EVERY SOURCE MATTER AND LANGUAGE COMBINED - so MAX_PAGES_PER_KEYWORD
   below (set generously high, to also serve the backfill script's much
   wider --days window) is essentially never hit by the daily job in
   practice. For the backfill script's wide window, a handful of the
   loosest KEYWORDS entries (the ones translating to very common French/
   Dutch tokens, e.g. "chiffrement de disque dur", "protection des
   terminaux") DO have totalCounts in the tens of thousands even within a
   single year, meaning MAX_PAGES_PER_KEYWORD * 500 will NOT retrieve their
   full historical depth - see "Known limitations" below for the honest,
   explicit caveat this creates for backfill coverage of those specific
   entries (narrow, brand-specific KEYWORDS like "DriveLock"/"idgard"/
   "BitLocker" are entirely unaffected - each had a totalCount of 0 or a
   handful across the platform's ENTIRE history during this build's live
   testing, so their full depth is always retrieved regardless of the
   page cap).

7. Record field mapping (from the real JSON shape returned, NOT from the
   earlier diligence's guesses):
   - publicationNumber: "BE-" + the publication's own `referenceNumber`
     field (e.g. "BE-BRUGGE-2026-037-TL-software autoluw_pub01") - this is
     the per-PUBLICATION reference (live-confirmed: republications/
     corrections of the same underlying procurement get a NEW
     referenceNumber with an incremented "_pub0N" suffix, e.g. "..._pub02" -
     43 of a random live 500-row sample carried a "_pub02" suffix, so this
     is a real, observed, non-theoretical pattern, not a guess).
   - correctionKey / contractFolderId: the publication's own `procedureId`
     field (a stable UUID that live-confirmed DOES repeat across multiple
     publications/corrections of what is otherwise the same underlying
     procurement - 2 of 498 distinct procedureIds in the same 500-row
     sample appeared more than once, with their referenceNumbers differing
     only in a trailing "_NNN" sequence number) - this is a genuinely
     lifecycle-spanning join key, unlike several sibling sources in this
     codebase where that field is honestly documented as "best guess, not
     cross-verified" (see fetch_pmp_lu.py/fetch_etenders_ie.py's own
     docstrings) - here it IS cross-verified, live, in this build.
   - isCorrectionHint: True only when `referenceNumber` ends in a `_pub0N`
     suffix with N > 1 (a textbook "this is a republished/corrected
     version" signal, live-confirmed to exist) - False otherwise, INCLUDING
     for the sizeable minority of references that don't follow the
     "_pub0N" convention at all (older/legacy entries use a different
     internal numbering scheme entirely, e.g. a bare "_002"/"_003" suffix
     on the dossier number - this fetcher does not attempt to interpret
     that second, less certain pattern, an honest scope limitation rather
     than a guess).
   - title/description/buyerName: each of these is authored in 1-3 of
     Belgium's official languages (NL/FR/DE) per publication (observed:
     most are monolingual NL or FR depending on the buyer's region, some
     carry both) - `pick_text()` below picks the first available of
     NL > FR > DE > EN in that fixed priority order (an arbitrary but
     consistent choice, not based on any per-record detected primary
     language) and does NOT concatenate multiple languages into one field.
   - noticeType: derived from the publication's own `noticeSubType` code
     (a numeric string like "16" or a special "E1".."E6" code) via a
     numeric-range bucketing REVERSE-ENGINEERED from the SPA's own
     `getPublicationFaseByCode()` helper function found in the large JS
     chunk (codes 1-6/E1/E2 => "PLANNING" => "pin-be"; 7-24/E3 =>
     "COMPETITION" => "cn-be"; 25-40/E4/E5/E6 => "AWARD" => "can-be") -
     this mapping is NOT independently documented anywhere public that this
     build found, it is reconstructed purely from the client's own
     minified source, so treat it as "very likely correct, not officially
     confirmed" (live sample cross-checks: noticeSubType "16" => "cn-be"
     and a real title with "Softwaresysteem... aanvragen" = a genuine open
     call, consistent; "E4"/"33" => "can-be" on records whose titles were
     clearly about an existing supply contract, also consistent).
   - cpvCodes: `cpvMainCode.code` + every `cpvAdditionalCodes[].code`, each
     with its trailing CPV check-digit suffix (e.g. "72210000-0") stripped
     down to the bare 8-digit code ("72210000") to match this codebase's
     existing cpvCodes format (confirmed against ted_shaped_final.json's
     own existing records, which store bare 8-digit strings, no check
     digit, no hyphen).
   - deadline: the publication's own `vaultSubmissionDeadline` field (an
     ISO-ish local datetime string, e.g. "2026-11-27T10:30:00", no explicit
     timezone - assumed Belgian local time, not independently confirmed
     against a second timezone-bearing field) - only the date portion is
     kept, same date-only simplification as every other source's `deadline`
     field in this codebase.
   - performanceLocation: {"nuts": <first nutsCodes[] entry>, "country":
     "BEL"} when `nutsCodes` is present, else None - a lighter-weight shape
     than the full street/city/postalZone/nuts/country dict some TED-origin
     records carry, because no street/city/postalZone data was found
     anywhere in this anonymous search response.
   - originalUrl: a working, live-confirmed-200 deep link into the
     platform's own public "BDA" quick-search page using the publication's
     reference number as the search term:
       https://www.publicprocurement.be/bda?terms=<url-encoded referenceNumber>
     HONEST CAVEAT: this is a SEARCH deep-link (same mechanism the SPA's own
     "BDAQuickSearch" component uses when a user presses Enter in the
     landing-page search box - verified by reading that exact component's
     source in the JS bundle), not a confirmed single-notice PERMALINK -
     the actual `/publication-workspace/<uuid>`-style direct detail route
     was NOT found in the specific JS chunks downloaded during this build's
     time budget (the chunk most likely to contain the public-facing router
     table was not conclusively identified). In practice this still reaches
     the correct notice for a human clicking through (the reference number
     is specific enough to usually return exactly one result), but it is
     not a guaranteed stable permalink the way e.g. TED's own notice URLs
     are - flagged honestly rather than assumed.
   - estimatedValue/currency/buyerEmail/buyerLegalType/buyerActivity/
     awardedTo/contractDurationMonths/accelerated/documentsUrl: all always
     None for this source - none of these fields were found anywhere in
     the anonymous public search response during this build (an
     `estimatedValue` field DOES exist in this platform's data model, but
     only inside the BUYER-side dossier-authoring API/UI, not in the public
     search projection; `documentsUrl` would require a separate
     presigned-URL exchange per document, per
     `VITE_PUBLICATION_DOCUMENTS_ARCHIVE_MODE=PRESIGNED` in env.config.js -
     out of scope for this build) - the same "honest gap, not silently
     fabricated" treatment as pmp_lu's missing estimatedValue/tenderned.nl's
     missing CPV codes.

KEYWORDS: starts from the exact same German/English list every other source
in this codebase uses verbatim (see fetch_vergabe_rlp.py), with French and
Dutch translations of the core product/concept terms ADDED on top (brand
names like DriveLock/idgard/BitLocker/IGEL/HYPERSECURE are NOT translated,
same reasoning as every other multilingual source) - Belgium's own notices
are predominantly NL/FR, so unlike Luxembourg (where the existing German
terms alone were judged to have a real chance of landing, given German is
one of its three official languages too) a translation gap was judged likely
here; the added FR/NL terms are curated for the most concrete/translatable
concepts (encryption, removable media, USB control, endpoint security,
secure file exchange, data sovereignty/residency) rather than a mechanical
translation of all ~70 base entries.

Known limitations:
- The loose server-side `terms` matching (see point 5 above) means the
  small handful of KEYWORDS entries that happen to translate into very
  common French/Dutch words (e.g. "chiffrement de disque dur" => 29,066
  historical hits before the client-side KEYWORD_PATTERN filter;
  "protection des terminaux" => 82,983) are NOT fully paginated through by
  MAX_PAGES_PER_KEYWORD even for the backfill script's wide window - only
  the most recent MAX_PAGES_PER_KEYWORD*PAGE_SIZE rows (by publicationDate,
  newest first) are inspected for a genuine KEYWORD_PATTERN match per such
  entry. This risks missing a genuine hit buried deep in one of these
  specific loose terms' long tail; it does NOT risk any false positive,
  since the precise client-side regex still gates every record that
  survives into the output. Narrow/brand-specific KEYWORDS are entirely
  unaffected (their true totalCount is always far below the page cap).
- noticeType's PLANNING/COMPETITION/AWARD bucketing (see point 7 above) is
  reverse-engineered from the SPA's own minified JS, not from any official
  published mapping - treated as "very likely correct", not "confirmed by
  the platform operator".
- originalUrl is a search deep-link, not a confirmed stable single-notice
  permalink (see point 7 above).
- No estimatedValue/currency/buyerEmail/buyerLegalType/buyerActivity/
  awardedTo/contractDurationMonths/accelerated/documentsUrl - not exposed by
  this anonymous endpoint (see point 7 above).
- This fetcher's own request pattern (up to ~105 keywords x up to
  MAX_PAGES_PER_KEYWORD pages each) has NOT been stress-tested at
  production scale for a WAF/rate-limit response the way etenders.gov.ie
  was in this same codebase - no blocking of any kind was observed across
  several hundred requests made during this build's own live testing
  (including the full KEYWORDS measurement pass behind backfill's --days
  default, see backfill_publicprocurement_be.py's own docstring), but that
  is still a smaller sample than what triggered a block on that sibling
  source. Flagged honestly as an open, unverified risk rather than assumed
  away.

Usage:
    python3 fetch_publicprocurement_be.py [--days N] [--out new_notices_found_publicprocurement_be.json] [--dataset ted_shaped_final.json]
"""
import argparse
import base64
import json
import re
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone

# PRODUCTION FIX / OPEN DIAGNOSTIC (2026-11-03, after the first real
# production run): the build/sandbox environment reached
# www.publicprocurement.be without any issue, but the real production
# server (Strato shared hosting) failed with a raw socket-level
# `TimeoutError: timed out` deep inside `socket.create_connection()` while
# trying to open the TCP connection to the Keycloak token endpoint - NOT an
# HTTP error, NOT a WAF block page, NOT a TLS/certificate problem (compare
# with base.gov.pt's two-round TLS fix earlier in this project - this is a
# different failure class: the connection attempt itself never completed).
#
# An initial theory (IPv6/IPv4 dual-stack "happy eyeballs" race, where
# create_connection() hangs on an unreachable AAAA address before falling
# back to the working A address) was CHECKED and does NOT hold up: a live
# DNS lookup for this host returns ONLY an A record (85.91.189.188 at the
# time of this check) and explicitly no AAAA record at all ("No address
# associated with hostname") - so there is no second address to even fall
# back to, and no IPv6 race can be happening. This theory is being recorded
# here, crossed out in spirit, rather than silently deleted, same
# transparency practice as the Portugal WAF-theory correction earlier in
# this project.
#
# [Speculation, not yet confirmed from the real production network path]:
# the remaining plausible explanations for a pure connect()-level hang to
# this one specific IPv4 address are (a) the Belgian server/CDN silently
# drops the TCP handshake from certain source IP ranges (e.g. known
# hosting-provider/cloud ASNs) as an anti-bot measure that produces a
# timeout rather than an HTTP block page or an immediate RST, or (b)
# Strato's own outbound firewall blocks this specific destination from this
# hosting account. These cannot be told apart without a diagnostic actually
# run FROM the production server - see the report back to the user for the
# exact commands requested for next time this needs debugging.
#
# The fix below (forcing IPv4-only address resolution, scoped to only this
# one host, not a global process-wide change) is kept as a cheap, harmless
# safety net - it is a no-op given the current single-A-record DNS answer,
# but costs nothing and would help automatically if that ever changes.
# A short retry loop was also added around the initial token fetch in
# main() (see below) so a single transient hiccup no longer aborts the
# whole run immediately, unlike before this fix.
_IPV4_ONLY_HOSTS = {"www.publicprocurement.be"}
_orig_getaddrinfo = socket.getaddrinfo


def _getaddrinfo_ipv4_preferred(host, port, family=0, type=0, proto=0, flags=0):
    if host in _IPV4_ONLY_HOSTS and family == 0:
        family = socket.AF_INET
    return _orig_getaddrinfo(host, port, family, type, proto, flags)


socket.getaddrinfo = _getaddrinfo_ipv4_preferred

AUTH_TOKEN_URL = "https://www.publicprocurement.be/auth/realms/supplier/protocol/openid-connect/token"
# Public, non-secret client_credentials pair, found embedded in plain text in
# https://www.publicprocurement.be/env.config.js, served to every anonymous
# visitor - see module docstring for the full approved-exception reasoning.
CLIENT_ID = "frontend-public"
CLIENT_SECRET = "dOgiVdH2CdB7sfwunDgWQ6FY4hkVAZTPUGGj4gcAtAw"
SEARCH_API_BASE = "https://www.publicprocurement.be/api/sea"
PUBLIC_PORTAL_URL = "https://www.publicprocurement.be"

SOURCE_NAME = "publicprocurement.be"
PUBNUM_PREFIX = "BE"
PAGE_SIZE = 500
MAX_PAGES_PER_KEYWORD = 20  # safety cap - see module docstring point 6/"Known limitations"

# Same full German/English KEYWORDS list as fetch_vergabe_rlp.py / every
# other European source in this codebase - copied verbatim, not shortened -
# PLUS curated French/Dutch translations of the core, concretely-translatable
# product/concept terms (brand names left untranslated, see module docstring).
KEYWORDS = [
    "DriveLock", "idgard", "BitLocker", "Sealed Cloud", "HYPERSECURE",
    "Endpoint Security", "Datenräume", "Wechseldatenträger",
    # Task #115 (2026-12-08): bare "IGEL" entfernt (war hier zusaetzlich zu
    # "IGEL OS" vorhanden) - "Igel" ist auch das deutsche Wort fuer das Tier
    # und matcht als vollstaendiges Wort in fachfremden Ausschreibungen (live
    # bestaetigt: LSA-115332720, Magdeburg Fliesenarbeiten, gefunden ueber
    # genau den Suchbegriff "IGEL"). Siehe fetch_new_notices.py (Task #114)
    # fuer die vollstaendige Begruendung inkl. TED-API-Testzahlen.
    "virtueller Datenraum", "Festplattenverschlüsselung", "IGEL OS",
    "Managed File Transfer", "Enterprise File Sync and Share", "ESET Endpoint", "SIEM/SOC", "File Share",
    "Virtual Data Room", "Removable Media Control", "Full Disk Encryption",
    "Secure File Transfer", "Secure File Exchange", "Application Control",
    "BitLocker Management", "USB Control", "USB-Kontrolle",
    "Schnittstellenkontrolle", "Port Control", "Application Allowlisting",
    "Endpoint Protection", "Endpoint Encryption", "Vulnerability Management",
    "Security Awareness", "Key Recovery", "Wechseldatenträgerkontrolle",
    "Application Behavior Control", "Verschlüsselung von USB-Datenträgern",
    "Encryption to Go", "Microsoft Defender Management",
    "Windows Firewall Management", "Local User and Group Management",
    "Security Configuration Management", "Endpoint Compliance",
    "Security Event Manager", "Agentic AI Control", "Hypersecure Platform",
    "sicherer Datenaustausch", "verschlüsselter Datenaustausch",
    "Filesharing", "File Sharing", "Secure Collaboration",
    "sichere externe Zusammenarbeit", "Gremienportal",
    "sichere Vorstandskommunikation", "verschlüsselter E-Mail-Anhang",
    "Secure Mail", "sichere Dateiübertragung", "Company Drive",
    "Datenhoheit", "Datensouveränität", "digitale Souveränität",
    "DSGVO-konforme Cloud", "Datenhaltung in Deutschland", "Betreiberzugriff",
    "Zero-Knowledge", "Gastbenutzer", "SharePoint-Alternative",
    "Dropbox-Alternative", "Common Criteria", "Datenresidenz",
    "Hosting in Deutschland", "Hosting in der EU", "regulierte Branche",
    "Awareness-Maßnahme", "Awareness-Schulung", "Application Whitelisting",
    "Sicherheitsbewusstsein",
    # French additions (core concepts only - brand names stay untranslated)
    "chiffrement de disque dur", "chiffrement intégral du disque",
    "salle de données virtuelle", "échange de données sécurisé",
    "transfert de fichiers sécurisé", "contrôle USB", "support amovible",
    "sécurité des terminaux", "contrôle des applications",
    "souveraineté des données", "souveraineté numérique",
    "résidence des données", "secteur réglementé",
    "protection des terminaux", "chiffrement des clés USB",
    # Dutch additions (core concepts only - brand names stay untranslated)
    "schijfversleuteling", "volledige schijfversleuteling",
    "virtuele dataroom", "veilige gegevensuitwisseling",
    "veilige bestandsoverdracht", "USB-controle", "verwisselbare media",
    "eindpuntbeveiliging", "applicatiecontrole", "datasoevereiniteit",
    "digitale soevereiniteit", "dataresidentie", "gereguleerde sector",
    "versleuteling van USB-sticks",
    # Task #93 (2026-12-02): Wettbewerber-Produktnamen aus dem Frontend-
    # Scoring-Profil "Wettbewerber" (keyword_api.php) ergaenzt - bisher
    # fetch-seitig komplett ungefiltert, d.h. eine Ausschreibung, die NUR
    # einen Konkurrenzbegriff (z.B. "Ivanti") und keinen unserer eigenen
    # DriveLock/idgard-Begriffe enthaelt, wurde nie abgeholt und konnte vom
    # Scoring-Profil deshalb auch nie markiert werden (konkret beobachtet:
    # TED-Notiz 730151-2026, Koeln, Ivanti-Rahmenvertrag). ACHTUNG: "Box",
    # "SharePoint", "OneDrive", "Dropbox", "Nextcloud", "ownCloud" sind auch
    # mit Wortgrenzen (\b) als Allgemeinbegriffe riskanter als die anderen,
    # eindeutigen Produktnamen hier - noch nicht einzeln live gegen diese
    # Quelle getestet, im Zweifel Treffer mit diesen Begriffen beim
    # Review kritischer pruefen.
    "Microsoft Intune", "Microsoft Defender",
    "Sophos",
    "Trellix",
    "Ivanti",
    "Lumension",
    "Netwrix Endpoint Protector",
    "CoSoSys",
    "itWatch",
    "Raynet",
    "WinMagic",
    "BitTruster",
    "MagicSword",
    "ThreatLocker",
    "Proofpoint",
    "Rapid7",
    "FTAPI",
    "DRACOON",
    "OneDrive",
    "ownCloud",
    "Nextcloud",
    "Citrix ShareFile",
    "Tresorit",
]
KEYWORD_PATTERN = re.compile(r"\b(?:" + "|".join(re.escape(k) for k in KEYWORDS) + r")\b", re.IGNORECASE)

LANG_PRIORITY = ("NL", "FR", "DE", "EN")

# Task #108 (2026-12-08, Nachtrag): live in Produktion wurde neben dem
# dokumentierten "_pub0N"-Muster (z.B. "_pub02") auch "_pub_0"/"_pub_02" mit
# einem ZUSAETZLICHEN Unterstrich zwischen "pub" und der Ziffer beobachtet -
# an derselben zugrundeliegenden Ausschreibung (De Vlaamse Radio en
# Televisieomroep, "Security awareness", referenceNumber
# "2025/OO/620_pub02" vs. "2025/OO/620_pub_0"). Die urspruengliche Regex
# (ohne "_?") hat dieses zweite Format GAR NICHT erkannt -> isCorrectionHint
# blieb fuer solche Records False, same-source-Duplikaterkennung
# (looks_like_duplicate_correction() in run_daily_digest.py, Task #108) griff
# dadurch NICHT, looks_like_duplicate_of_master() ueberspringt Same-Source
# bewusst (Sache von isCorrection/correctionOf) - ein "_pub_0N"-Record mit
# N>1 haette also unentdeckt als neue, unabhaengige Ausschreibung
# durchrutschen koennen. Optionaler Unterstrich ("_?") schliesst diese
# Luecke, ohne das bewusst NICHT interpretierte, unsicherere bare
# "_002"/"_003"-Muster (siehe Docstring "Known limitations") anzutasten.
CORRECTION_SUFFIX_RE = re.compile(r"_pub_?0*(\d+)$")
CPV_CODE_RE = re.compile(r"^(\d{8})")

_token_cache = {"token": None, "exp": 0.0}


def get_access_token(force_refresh=False):
    """client_credentials token exchange against the real Keycloak realm
    this platform's own SPA uses, with the PUBLIC, non-secret client_id/
    client_secret pair found in env.config.js - see module docstring."""
    now = time.time()
    if not force_refresh and _token_cache["token"] and _token_cache["exp"] > now + 30:
        return _token_cache["token"]
    basic = base64.b64encode(f"{CLIENT_ID}:{CLIENT_SECRET}".encode()).decode()
    data = urllib.parse.urlencode({"grant_type": "client_credentials", "scope": "openid"}).encode()
    req = urllib.request.Request(
        AUTH_TOKEN_URL,
        data=data,
        headers={
            "Authorization": f"Basic {basic}",
            "Content-Type": "application/x-www-form-urlencoded",
        },
    )
    with urllib.request.urlopen(req, timeout=30) as r:
        payload = json.loads(r.read().decode("utf-8"))
    _token_cache["token"] = payload["access_token"]
    _token_cache["exp"] = now + float(payload.get("expires_in", 3600))
    return _token_cache["token"]


def api_post(path, body, retries=3, timeout=30):
    """POST against the search API. Always sends a fresh BelGov-Trace-Id -
    see module docstring point 4 for why this single header is required
    (without it the gateway returns a bare, bodyless HTTP 400, no WAF/bot
    fingerprinting headers needed once it is present)."""
    data = json.dumps(body).encode("utf-8")
    for attempt in range(retries):
        token = get_access_token()
        req = urllib.request.Request(
            SEARCH_API_BASE + path,
            data=data,
            method="POST",
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
                "BelGov-Trace-Id": str(uuid.uuid4()),
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            if e.code == 401:
                get_access_token(force_refresh=True)
                continue
            print(f"  HTTPError {e.code} for {path} (attempt {attempt+1}/{retries})")
            time.sleep(2)
        except Exception as e:
            print(f"  error {e} for {path} (attempt {attempt+1}/{retries})")
            time.sleep(2)
    return None


def pick_text(items):
    """items: list of {"language": "NL"/"FR"/"DE"/"EN", "text": "..."}.
    Picks the first available in LANG_PRIORITY order, else any available -
    see module docstring on why this does not try to merge languages."""
    if not items:
        return None
    by_lang = {}
    for i in items:
        lang = i.get("language")
        text = i.get("text")
        if lang and text and lang not in by_lang:
            by_lang[lang] = text
    for lang in LANG_PRIORITY:
        if lang in by_lang:
            return by_lang[lang]
    for v in by_lang.values():
        return v
    return None


def all_text(items):
    """Combined text across every authored language, for keyword matching
    (unlike pick_text, this does NOT stop at the first language - a genuine
    keyword hit might only be present in e.g. the FR text of a bilingual
    notice whose pick_text()-selected title happens to be NL)."""
    if not items:
        return ""
    return " ".join(i.get("text") or "" for i in items)


def strip_cpv_check_digit(code):
    """"72210000-0" -> "72210000" - matches this codebase's existing bare
    8-digit cpvCodes format (confirmed against ted_shaped_final.json)."""
    if not code:
        return None
    m = CPV_CODE_RE.match(code)
    return m.group(1) if m else code


def extract_cpv_codes(pub):
    codes = []
    main = (pub.get("cpvMainCode") or {}).get("code")
    if main:
        c = strip_cpv_check_digit(main)
        if c and c not in codes:
            codes.append(c)
    for extra in pub.get("cpvAdditionalCodes") or []:
        c = strip_cpv_check_digit(extra.get("code"))
        if c and c not in codes:
            codes.append(c)
    return codes


# Reverse-engineered from this platform's own SPA (the minified
# `getPublicationFaseByCode()` helper) - see module docstring point 7.
_PLANNING_CODES = {"E1", "E2"}
_AWARD_CODES = {"E4", "E5", "E6"}
_COMPETITION_CODES = {"E3"}


def map_notice_type(notice_sub_type):
    if not notice_sub_type:
        return "cn-be"
    s = str(notice_sub_type).strip().upper()
    if s in _PLANNING_CODES:
        return "pin-be"
    if s in _AWARD_CODES:
        return "can-be"
    if s in _COMPETITION_CODES:
        return "cn-be"
    try:
        n = int(s)
    except ValueError:
        return "cn-be"
    if 1 <= n <= 6:
        return "pin-be"
    if 7 <= n <= 24:
        return "cn-be"
    if 25 <= n <= 40:
        return "can-be"
    return "cn-be"


def parse_correction_hint(reference_number):
    if not reference_number:
        return False
    m = CORRECTION_SUFFIX_RE.search(reference_number)
    if not m:
        return False
    try:
        return int(m.group(1)) > 1
    except ValueError:
        return False


def search_keyword(keyword, date_from, date_to):
    """Walks up to MAX_PAGES_PER_KEYWORD pages of the loose server-side
    `terms` search (see module docstring point 5) for one keyword within
    [date_from, date_to]. Returns the raw publication dicts - the caller
    still must apply KEYWORD_PATTERN to title+description before trusting
    any of these as a genuine hit."""
    results = []
    for page in range(1, MAX_PAGES_PER_KEYWORD + 1):
        resp = api_post("/search/publications", {
            "terms": keyword,
            "publicationDateFrom": date_from,
            "publicationDateTo": date_to,
            "page": page,
            "pageSize": PAGE_SIZE,
        })
        if resp is None:
            print(f"  WARNING: query failed for keyword {keyword!r} page {page} - stopping pagination for this keyword.")
            break
        pubs = resp.get("publications", [])
        if not pubs:
            break
        results.extend(pubs)
        if len(pubs) < PAGE_SIZE:
            break
        time.sleep(0.15)
    return results


def build_record(pub):
    dossier = pub.get("dossier") or {}
    titles = dossier.get("titles") or []
    descriptions = dossier.get("descriptions") or []
    title = pick_text(titles)
    if not title:
        return None
    description = pick_text(descriptions)

    reference_number = pub.get("referenceNumber")
    if not reference_number:
        return None
    procedure_id = pub.get("procedureId")

    organisation = pub.get("organisation") or {}
    buyer_name = pick_text(organisation.get("organisationNames"))

    lots = pub.get("lots") or []
    lot_name = pick_text(lots[0].get("titles")) if lots else None

    nuts_codes = pub.get("nutsCodes") or []
    performance_location = {"nuts": nuts_codes[0], "country": "BEL"} if nuts_codes else None

    deadline = pub.get("vaultSubmissionDeadline")
    if deadline:
        deadline = deadline.split("T")[0]

    procedure_type = dossier.get("procurementProcedureType")

    return {
        "publicationNumber": f"{PUBNUM_PREFIX}-{reference_number}",
        "title": title,
        "buyerName": buyer_name,
        "country": "BEL",
        "publicationDate": pub.get("publicationDate"),
        "deadline": deadline,
        "noticeType": map_notice_type(pub.get("noticeSubType")),
        "procedureType": procedure_type,
        "cpvCodes": extract_cpv_codes(pub),
        "estimatedValue": None,
        "currency": None,
        "description": description,
        "originalUrl": f"{PUBLIC_PORTAL_URL}/bda?terms={urllib.parse.quote(reference_number)}",
        "lotName": lot_name,
        "awardedTo": None,
        "documentsUrl": None,
        "contractDurationMonths": None,
        "buyerEmail": None,
        "buyerLegalType": None,
        "buyerActivity": None,
        "contractFolderId": procedure_id,
        "internalId": dossier.get("referenceNumber") or dossier.get("number"),
        "procedureCode": procedure_type,
        "accelerated": None,
        "performanceLocation": performance_location,
        "source": SOURCE_NAME,
        "correctionKey": procedure_id,
        "isCorrectionHint": parse_correction_hint(reference_number),
        # kept for the local keyword-match check only, stripped before output
        "_titles": titles,
        "_descriptions": descriptions,
    }


def normalize_title(title):
    if not title:
        return ""
    t = title.lower().strip()
    parts = [p.strip() for p in t.split("–") if p.strip()]
    tail = parts[-1] if parts else t
    tail = re.sub(r"\s+", " ", tail)
    return tail if len(tail) >= 8 else ""


def looks_like_cross_source_duplicate(rec, existing):
    new_tail = normalize_title(rec.get("title"))
    if not new_tail:
        return None
    new_buyer = (rec.get("buyerName") or "").lower().strip()
    for ex in existing:
        ex_tail = normalize_title(ex.get("title"))
        if not ex_tail:
            continue
        if new_tail == ex_tail or new_tail in ex_tail or ex_tail in new_tail:
            ex_buyer = (ex.get("buyerName") or "").lower().strip()
            if new_buyer and ex_buyer and new_buyer[:15] not in ex_buyer and ex_buyer[:15] not in new_buyer:
                continue
            return ex.get("publicationNumber")
    return None


def main():
    parser = argparse.ArgumentParser(description="Detect new DriveLock/idgard-relevant tenders on publicprocurement.be (Belgium).")
    parser.add_argument("--days", type=int, default=3, help="Lookback window in days (default: 3)")
    parser.add_argument("--out", type=str, default="new_notices_found_publicprocurement_be.json", help="Output JSON path")
    parser.add_argument("--dataset", type=str, default="ted_shaped_final.json", help="Existing dataset path for dedup")
    args = parser.parse_args()

    with open(args.dataset, "r", encoding="utf-8") as f:
        existing = json.load(f)
    existing_ids = {r["publicationNumber"] for r in existing}
    print(f"Existing dataset: {len(existing)} records")

    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=args.days)
    date_from = cutoff.strftime("%Y-%m-%d")
    date_to = (now + timedelta(days=1)).strftime("%Y-%m-%d")

    print(f"Authenticating against Keycloak realm 'supplier' (public client_credentials)...")
    # PRODUCTION FIX (2026-11-03): this call used to be unguarded - a single
    # transient connection hiccup (see the IPv4-forcing fix above this
    # function, same root cause) crashed the whole script immediately with
    # no retry at all, unlike every other network call in this file (see
    # api_post()'s own retry loop). Give it the same resilience: a few
    # attempts with a short backoff before giving up for real.
    last_err = None
    for attempt in range(3):
        try:
            get_access_token()
            last_err = None
            break
        except Exception as e:
            last_err = e
            print(f"  attempt {attempt+1}/3 failed ({e}), retrying in 5s...")
            time.sleep(5)
    if last_err is not None:
        raise last_err
    print("  OK, bearer token obtained.")

    candidates_by_ref = {}
    for kw in KEYWORDS:
        print(f"Querying publicprocurement.be for keyword {kw!r} ({date_from}..{date_to})...")
        pubs = search_keyword(kw, date_from, date_to)
        hits_this_kw = 0
        for pub in pubs:
            rn = pub.get("referenceNumber")
            if not rn or rn in candidates_by_ref:
                continue
            dossier = pub.get("dossier") or {}
            blob = all_text(dossier.get("titles")) + " " + all_text(dossier.get("descriptions"))
            if KEYWORD_PATTERN.search(blob):
                candidates_by_ref[rn] = pub
                hits_this_kw += 1
        print(f"  {kw}: {len(pubs)} row(s) from the platform's own loose search, {hits_this_kw} genuine new keyword hit(s)")
        time.sleep(0.3)

    print(f"\n{len(candidates_by_ref)} genuinely distinct candidate(s) across all keywords (precise word-boundary match).")

    new_records = []
    seen_ids = set()
    for rn, pub in candidates_by_ref.items():
        rec = build_record(pub)
        if rec is None:
            continue
        rec.pop("_titles", None)
        rec.pop("_descriptions", None)
        pn = rec["publicationNumber"]
        if pn in existing_ids or pn in seen_ids:
            continue
        if rec["publicationDate"]:
            try:
                pub_dt = datetime.strptime(rec["publicationDate"], "%Y-%m-%d").replace(tzinfo=timezone.utc)
                if pub_dt < cutoff:
                    continue
            except ValueError:
                pass
        dup_of = looks_like_cross_source_duplicate(rec, existing)
        if dup_of:
            print(f"  SKIP (likely same tender already in dataset as {dup_of}): {pn} -> {rec['title']!r}")
            continue
        seen_ids.add(pn)
        new_records.append(rec)
        print(f"  NEW: {pn} -> {rec['title']!r} (buyer: {rec['buyerName']})")

    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(new_records, f, ensure_ascii=False, indent=2)
    print(f"\nDone. {len(new_records)} genuinely new record(s) written to {args.out}")


if __name__ == "__main__":
    main()
