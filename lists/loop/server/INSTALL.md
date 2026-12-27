# Installing the filter loop on pax-api (v0.8.43; every 2 weeks since 27 Dec 2026)

Once, on the api server (api.paxpeace.com), as root, after pax-server-update has installed 0.8.43
(`/opt/pax/current/src/server/pax_server/__init__.py` says 0.8.43). Every command below can be typed
into the Hetzner web console: none uses `& | " : $`.

1. Install (user, directories, venv with pytest, units, Caddy `/filter-packs/`, timer):

       python3 /opt/pax/current/src/lists/loop/server/install.py

   The Caddyfile is backed up to `/etc/caddy/Caddyfile.before-filter-packs`, validated with
   `caddy validate`, and put back untouched if the check fails. Check what is installed with
   `python3 /opt/pax/current/src/lists/loop/server/install.py --check`.

2. The filter key. At the prompt, type the key: hex (64 characters, 0-9 a-f) or base64 of the 32-byte
   seed. It is not echoed, is checked against the pinned filter keys, and is stored as hex in
   `/etc/credstore/pax-filter-key` (root, 0400). Nothing is written if it doesn't match.

       python3 /opt/pax/current/src/lists/loop/nightly.py import-key

   Check it (prints the public half only):

       python3 /opt/pax/current/src/lists/loop/nightly.py check-key

3. A first run now, gates only (nothing signed or published), to see it pass on this box. It takes
   about as long as a real night (an hour or two: homepage checks are rate-limited):

       python3 /opt/pax/current/src/lists/loop/server/install.py --dry-run

4. The first real run. After it, the timer makes a new pack every 2 weeks at 03:00 UTC: it fires
   daily, and the service skips the run unless the last good run (the stamp
   `/var/lib/pax-loop/last-success`) is 13 days old or more. A failed run leaves no stamp, so it is
   retried the next day. To run again sooner, delete the stamp first.

       systemctl start --no-block pax-filter-loop.service
       journalctl -fu pax-filter-loop

   Then `python3 /opt/pax/current/src/lists/loop/nightly.py status`, and
   `curl -sI https://api.paxpeace.com/filter-packs/filter-pack.json` should answer 200.

5. Website: add `lists/loop/server/website-_redirects` to the Cloudflare Pages site as `_redirects` (one
   upload with the rest of the site) so `www.paxpeace.com/filter-packs/` redirects to the server.

On pax-api the 2-week schedule was first set by hand (27 Dec 2026) as drop-ins,
`/etc/systemd/system/pax-filter-loop.timer.d/override.conf` and
`/etc/systemd/system/pax-filter-loop.service.d/fortnightly.conf`. `install.py` removes them, since the
units carry the same schedule now. pax-server-update never touches the units or drop-ins.

Undo: `systemctl disable --now pax-filter-loop.timer`, restore the Caddyfile backup and
`systemctl reload caddy`. The published packs stay valid; clients keep the newest they took.
