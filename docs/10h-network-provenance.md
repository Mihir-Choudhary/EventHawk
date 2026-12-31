# Network Provenance

Open **Tools > Network Provenance**. One table answers: which process looked up which name (Sysmon 22), then connected to which address (Sysmon 3), and which part of that chain is missing. It works in both modes; Juggernaut asks first when the events are many. Rows are leads, not proof.

<img src="screenshots/network_provenance.png" alt="Network Provenance: DNS lookups linked to the connections that used their answers (made-up demo data)"/>

## How a link is made

On the same host, an **outbound** connection (Sysmon `Initiated` true) to one of the addresses a lookup returned, from the same process, at or after the lookup and at most the **window** later, is linked. The window defaults to **300 s** and can be changed: DNS TTL is not logged, so it is a choice, not a measured rule, and every export states the value used. A link reads "connected to an address this lookup returned": a time association, not proof that the connection used that answer.

- The process is matched by ProcessGuid; when the GUID is missing, by host, PID and time, labelled **inferred**.
- A connection opened before the lookup never matches, whatever the window.
- Every link is kept: one name can return several addresses, one address can be reached by several names.
- A connection to an address only another process's lookup returned is its own weaker row, never merged into a same-process match.
- Inbound connections are listed, never linked. IPv4-mapped addresses (`::ffff:192.0.2.1`) are compared as IPv4. Unknown tokens in `QueryResults` are shown, not dropped. Copies of a log count once.

## What you see

Columns: time, host, process, user, domain, status, **resolved to** (what the lookup returned, from Sysmon 22 QueryResults: addresses first, then other answers named by record type, such as CNAME, NS, SOA or SRV), connections, first, last, count, delay from the lookup to the first connection, the match, whether the "no observed" filters apply, and a review priority with its reasons (from the IOC scorer's domain heuristics). **Chains / By process / By domain** regroups the same rows. Search and a column filter narrow them.

| Filter | Meaning | Why it can be a false alarm |
|---|---|---|
| Resolved and connected | The full chain | Still only a lead |
| Resolved, no observed connection | A lookup with no matching connection | The connection was blocked, not logged by the Sysmon config, not TCP, after the log ended, or the process only looked up the name |
| Connected, no prior lookup observed | A connection with no matching lookup before it | A hardcoded IP, an answer cached from before the log began, the hosts file, DNS over HTTPS, another process resolved it, or DNS events are not logged |

Also: failed lookups (`QueryStatus` not 0), the first lookup of each domain per host, another process's lookup, inbound, process not identified (rows whose lookup or connection names no process found in the loaded logs). The two "no observed" filters read **Unavailable** for a row outside the time both Sysmon 3 and 22 were observed on its host; that time is shown above the table per host. Activity outside it is not visible.

The selected row opens its [Process Dossier](10g-process-dossier.md), an Around tab, Threat Intel with its domain or address, or **Add to Case**. **Export…** (HTML report, Excel, CSV, JSON) writes the shown rows with the window and the coverage; CSV is [formula-safe](11-exporting.md) and the HTML opens offline.

## Without Sysmon

Neither event 3 nor 22: the window says so and shows no table. Only 3: connections per process, the DNS columns and both DNS-based filters read Unavailable. Only 22: lookups per process, the connection columns read Unavailable. "No DNS events" is never presented as a finding. Security 5156 (Windows Filtering Platform) and DNS-Client logs are not used in 2.0.
