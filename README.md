# Ansible Role: `falco_monitoring`

![Ansible Lint](https://github.com/NET-CRY/ansible-role-falco-monitoring/actions/workflows/lint.yml/badge.svg)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

Installs and configures **Falco** (Cloud-Native Runtime Security via `modern_ebpf`) for real-time detection of rootkits, tampered system binaries, and suspicious system calls (syscalls)—optimized for seamless integration with **Zabbix** (Zabbix Agent 1 & Zabbix Agent 2).

## Key Features

* **Maintenance-Free During Frequent Updates:** Unlike traditional file-integrity scanners (`rkhunter`, `AIDE`), Falco operates at the kernel level (`modern_ebpf`). Daily package updates (`apt`, `dnf`, `zypper`) do not trigger false positives and never require re-initializing a hash database.
* **Multi-OS Support:** Automatic repository setup and installation for **Debian/Ubuntu**, **RedHat/RHEL clones**, and **SUSE/SLES**.
* **Flexible Zabbix Modes:** Supports both **Active Checks** (default, real-time log monitoring) and **Passive Checks** (polling via an offset-tracking script for isolated networks without outbound port `10051` access).
* **Secure Permissions:** Automatically grants POSIX ACLs (`setfacl`) to the `zabbix` user on the Falco log directory (including logrotate integration), provided a Zabbix agent is present on the target system.

---

## Requirements

* **Target System:** Linux with kernel **>= 5.8** (required for the `modern_ebpf` driver without external kernel modules or headers).
* **Ansible Collections:** `ansible.builtin`, `ansible.posix` (optional), and `community.general` (for `zypper_repository` on SUSE).
* **Zabbix:** Zabbix Server 6.0 / 6.4 / 7.0 with `zabbix-agent` or `zabbix-agent2` installed on the target host.

---

## Role Variables

All default values are defined in `defaults/main.yml` and can be overridden at the playbook, group, or host level:

| Variable | Default | Description |
| :--- | :--- | :--- |
| `falco_zabbix_mode` | `"active"` | Zabbix monitoring mode: `"active"` (recommended, uses `log[...]`) or `"passive"` (uses `UserParameter` + offset script). |
| `falco_log_dir` | `"/var/log/falco"` | Directory where Falco stores its JSON event logs. |
| `falco_events_file` | `"{{ falco_log_dir }}/events.json"` | Path to the JSON log file monitored by Zabbix. |
| `falco_engine_kind` | `"modern_ebpf"` | Falco capture engine (`modern_ebpf`, `kmod`, or `ebpf`). |
| `falco_min_priority` | `"warning"` | Minimum severity level for logged events (`emergency`, `alert`, `critical`, `error`, `warning`, `notice`, `info`, `debug`). |
| `falco_custom_rules` | `""` | Optional multi-line YAML block for custom Falco rules or overrides (`/etc/falco/rules.d/99-custom-overrides.yaml`). |

---

## Example Playbooks

### 1. Standard Deployment (Zabbix Active Mode)

```yaml
---
- name: Deploy Falco Runtime Security
  hosts: all
  become: true

  roles:
    - role: falco_monitoring
```

### 2. Host-Specific Overrides (e.g., Passive Mode for DMZ Servers & Custom Rules)

In `host_vars/dmz-server01.yml`:

```yaml
---
falco_zabbix_mode: "passive"
falco_min_priority: "error"

falco_custom_rules: |
  - rule: Host Write Below Binary Dir or Preload
    desc: Detects unauthorized write access to system binaries or ld.so.preload on the host
    condition: >
      open_write and container.id = host and
      (fd.directory in (/bin, /sbin, /usr/bin, /usr/sbin) or fd.name = /etc/ld.so.preload) and
      not proc.name in (dpkg, apt, apt-get, rpm, dnf, yum, zypper, zypp-refresh, systemd-tmpfile)
    output: >
      Unauthorized write to system binary or ld.so.preload
      (user=%user.name command=%proc.cmdline file=%fd.name)
    priority: CRITICAL
    tags: [filesystem, host, rootkit]
```

---

## Zabbix Integration

Two ready-to-use Zabbix templates are included in the root directory of this role (formatted for Zabbix 7.0; for 6.0/6.4 simply change `version: '7.0'` in the header):

1. **`template_falco_runtime.yaml`** – For the default `falco_zabbix_mode: "active"` (recommended).
2. **`template_falco_passive.yaml`** – For `falco_zabbix_mode: "passive"`.

### Step 1: Import the Template into Zabbix
1. Open the Zabbix web interface and navigate to **Data collection -> Templates**.
2. Click **Import** in the top right corner.
3. Select the appropriate `.yaml` file and confirm the import.
4. Link the template (**`Linux Falco Runtime Security`** or **`Linux Falco Runtime Security (Passive)`**) to your monitored Linux hosts.

### Step 2: Verify Agent Prerequisites
* **In Active Mode (`active`):** Ensure `ServerActive=<ZABBIX-SERVER-IP>` and `Hostname=<EXACT-ZABBIX-HOSTNAME>` are configured in `zabbix_agentd.conf` or `zabbix_agent2.conf`, and outbound traffic on port `10051/TCP` is allowed.
* **In Passive Mode (`passive`):** No outbound connection from the host is required; the role automatically deploys `/usr/local/bin/check_falco_passive.sh` and configures `UserParameter=security.falco.events`.

### Alert Behavior (`recovery_mode: NONE`)
All security triggers are configured to **remain in the `PROBLEM` state** once triggered until an administrator investigates the event and manually closes it in the Zabbix dashboard (**Update -> Close problem**).

---

## Functional Verification

After deploying the role and linking the template, you can verify the entire alerting pipeline by running a harmless command on the target server:

```bash
# Triggers the built-in "Read sensitive file untrusted" (Warning) rule
cat /etc/shadow > /dev/null
```

1. **Check the Falco log:** A new JSON entry appears immediately in `/var/log/falco/events.json`.
2. **Check Zabbix:** Within a few seconds (Active Mode) or up to 30 seconds (Passive Mode), an alert appears under **Monitoring -> Problems**:
   `Falco Warning: ... Sensitive file opened for reading by non-trusted program | file=/etc/shadow ...`
3. **Close the test alert:** Click on the problem in Zabbix, select **Update**, check **Close problem**, and confirm.

## Generating Rule Exceptions (`gen-falco-exception.sh`)

To eliminate recurring false positives (e.g., from backup agents, compliance scanners like Mondoo, or local management tools), this role installs `jq` and deploys `/usr/local/bin/gen-falco-exception.sh` on every managed host.

The script parses `/var/log/falco/events.json`, deduplicates matching `Read sensitive file untrusted` events (separating host processes from container process trees), and generates valid Falco exception rules:

```bash
# Preview raw Falco exception YAML on the target host
gen-falco-exception.sh

# Output directly formatted for Ansible host_vars / group_vars
gen-falco-exception.sh --ansible
```

Copy the generated `falco_custom_rules` block into your host's `host_vars/<hostname>.yml` and re-run the playbook. Before restarting the service, the role automatically validates the complete rule set using `falco -c /etc/falco/falco.yaml --dry-run`.

---

## Automated Tests

The `tests/` directory contains a standalone test playbook (`tests/test.yml`) that performs both a syntax check and an end-to-end functional test (verifying the Falco service status, triggering a harmless test event, confirming writes to `events.json`, and testing the Zabbix agent key in `passive` mode):

```bash
# 1. Syntax check only
ansible-playbook -i tests/inventory tests/test.yml --syntax-check

# 2. End-to-end integration test on a target host (e.g., cerberus)
ansible-playbook -i cerberus, tests/test.yml

# 3. Test in Passive mode
ansible-playbook -i cerberus, tests/test.yml -e "falco_zabbix_mode=passive"
```

---

## License & Author

* **License:** MIT
* **Purpose:** Linux Runtime Security & Intrusion Detection with Ansible and Zabbix
