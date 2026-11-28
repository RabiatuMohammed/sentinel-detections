# Evidence screenshot review checklist

Review every file in `evidence/` by eye before sharing. None of these has been confirmed clean; text recognition misses things.

**On every image, check for:** a browser address bar or tab strip; a tenant name (`NETORGFT…`, `…onmicrosoft.com`) or tenant ID; the subscription ID; any personal email address; anything you did not intend to publish. Blacked-out boxes must cover the whole value, with no characters showing at the edges.

## First: address bar and tenant identifiers

- [ ] `13-opera-session-killed.png`: Opera address bar must be cropped off (it showed the SharePoint tenant host). Check the tab strip and side panel are gone.
- [ ] `24-opera-session-killed-2309.png`: Microsoft sign-in page. The address bar must be cropped off (the sign-in URL carries the tenant ID). Shows the testleaver address by design.

## Second: testleaver address

Each of these is expected to show `testleaver@securescalesystems.com`. Confirm that is the only real address visible and that you accept it being public.

- [ ] `01-incident-181-two-alerts-closed.png`: case title; also your name as owner and the tag
- [ ] `06-incident-203-created.png`: incident title in the query result
- [ ] `09-revoke-request-and-response.png`: Graph URI; also a Graph request ID
- [ ] `11-case-187-overview.png`: case title; also the VPN IPv6 entity and your name
- [ ] `12-case-187-comment.png`: playbook comment
- [ ] `16-scope-site-url.png`: Site_Url; the tenant name must be under the `[tenant]` boxes in both cells

## Remaining files

- [ ] `02-runs-history-no-run-after-2206.png`: subscription ID line must be fully blacked out; run IDs visible
- [ ] `03-vpn-americas-ip.png`: VPN panel; only the shared VPN IPv4 address
- [ ] `04-download-complete.png`: download pop-up; file name only
- [ ] `05-officeactivity-arrived.png`: query result; VPN IPv6 address
- [ ] `07-runs-history-auto-run.png`: subscription ID line must be fully blacked out
- [ ] `08-run-diagram-all-green.png`: run diagram
- [ ] `10-revoke-status-200.png`: client and action tracking IDs, Graph request ID
- [ ] `14-entra-audit-revoke-actor.png`: service principal ID, correlation ID, workflow ID in the user-agent line
- [ ] `15-entra-audit-modified-properties.png`: target shown as testleaver
- [ ] `17-health-check-zero-late.png`: query result
- [ ] `18-watchlist-item-added.png`: SearchKey; tenant name under the `[tenant]` boxes
- [ ] `19-folder-renamed-q4-admin.png`: OneDrive with the "Test Leaver" display name; address bar cropped off
- [ ] `20-q4-admin-records-arrived.png`: Site_Url under the `[tenant]` box; VPN IPv6 address
- [ ] `21-runs-history-auto-run-2302.png`: subscription ID line must be fully blacked out
- [ ] `22-run-2302-diagram.png`: run diagram
- [ ] `23-run-2302-tracking-203.png`: client and action tracking IDs, Graph request ID
- [ ] `25-incident-203-two-alerts.png`: query result
- [ ] `26-alert-custom-details.png`: Sites value under the `[tenant]` box
- [ ] `27-entra-audit-2302-actor.png`: service principal ID, correlation ID, workflow ID
- [ ] `28-entra-audit-2302-modified.png`: old and new StsRefreshTokensValidFrom values
