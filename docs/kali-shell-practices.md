# Kali Linux Shell practices

This lab adds a local Bash workflow for defensive SIEM practice. It uses synthetic authentication events, local file exports, and read-only system observations. The scripts do not scan networks, attempt logins, change firewall rules, install software, or send events to remote Wazuh or Splunk services.

Kali is a Debian-based distribution for security testing and auditing. These exercises keep that work inside an authorized local lab and do not use Kali tools against third-party systems. See the [Kali Linux documentation](https://www.kali.org/docs/introduction/what-is-kali-linux/).

## Run the offline practice

From the repository root, create a private working directory and run the local workflow:

```bash
workdir="$(mktemp -d "${TMPDIR:-/tmp}/siem-kali.XXXXXX")"
scripts/kali/preflight.sh
scripts/kali/run_local_practice.sh --output-dir "$workdir/run"
scripts/kali/test_practices.sh
```

The workflow creates synthetic authentication records, summarizes the log and JSONL data, removes identity and host fields from a minimized copy, checks file hashes, and packages the synthetic fixtures with a SHA-256 sidecar. Its output directory is created with mode `0700`; generated files use mode `0600`.

Use the individual scripts when you want to inspect one stage. `triage_auth_log.sh` reports counts and hashes source addresses before displaying labels. `triage_jsonl.sh` and `splunk_export_summary.sh` print event-category counts only. `minimize_jsonl.sh` accepts records marked `synthetic: true` and keeps an explicit allowlist of fields. `integrity_audit.sh` creates or checks a local SHA-256 manifest without following symbolic links.

## Validate Wazuh and Splunk data locally

`wazuh_logtest.sh` passes the generated authentication fixture to a local `wazuh-logtest` binary. The script checks the fixture marker and documentation-only address range before invoking the tool. Wazuh documents `wazuh-logtest` as a way to test decoders and rules against provided log samples; validate custom rules with the version used in your own lab before deploying them. See [Wazuh: Testing decoders and rules](https://documentation.wazuh.com/current/user-manual/ruleset/testing.html).

For Splunk, export JSONL from an authorized lab search and pass the file to `splunk_export_summary.sh`. That script reads the file locally. It does not use HEC, an API token, `curl`, or the Splunk CLI. Splunk's [HEC cURL documentation](https://help.splunk.com/en/splunk-enterprise/get-started/get-data-in/10.6/get-data-with-http-event-collector/use-curl-to-manage-http-event-collector-tokens-events-and-services) is relevant only if you later build an explicitly authorized integration; do not place tokens in this repository or in shell history.

The optional `journal_summary.sh` reads a bounded window for one allowlisted local systemd unit and reports severity counts without printing message text. It requires `--confirm-authorized`. `host_snapshot.sh` writes a small local posture report; review it before sharing. Neither script changes host state.

## Check the scripts

The regression suite uses a temporary directory and synthetic inputs. It checks parsing, minimization, file permissions, integrity changes, archive checksums, and Bash syntax. Run it with:

```bash
scripts/kali/test_practices.sh
```

If ShellCheck is installed, the suite runs it as an additional check. The Wazuh XML check requires `xmllint`. The separate log-sample check requires a local `wazuh-logtest` binary. Both Wazuh checks are optional.

Do not run these scripts with elevated privileges. Use only synthetic fixtures or local data you are authorized to review. Keep generated snapshots and evidence private until you have checked them for sensitive details.

## GitHub language statistics

GitHub uses Linguist to identify source files and calculate repository language shares from code bytes. A push to the default branch queues a low-priority analysis, so the language API can take time to reflect a new commit. See [GitHub's repository language documentation](https://docs.github.com/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-repository-languages) and [How Linguist works](https://github.com/github-linguist/linguist/blob/main/docs/how-linguist-works.md).

## Source documentation

- [Kali Linux: What is Kali Linux?](https://www.kali.org/docs/introduction/what-is-kali-linux/)
- [Wazuh: Testing decoders and rules](https://documentation.wazuh.com/current/user-manual/ruleset/testing.html)
- [Splunk: Use cURL with HTTP Event Collector](https://help.splunk.com/en/splunk-enterprise/get-started/get-data-in/10.6/get-data-with-http-event-collector/use-curl-to-manage-http-event-collector-tokens-events-and-services)
- [GitHub: About repository languages](https://docs.github.com/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-repository-languages)
- [GitHub Linguist: How Linguist works](https://github.com/github-linguist/linguist/blob/main/docs/how-linguist-works.md)
