# Security Homelab: Wazuh, pfSense and Active Directory

In order to learn how a security operations centre (SOC) works, I built a small lab in VirtualBox with a firewall, a Windows domain and a SIEM (Wazuh). I used it to practice what SOC analysts do every day: collecting logs, writing detections and reading alerts.

## Key learning outcomes

- Set up pfSense as the lab's firewall and router, with DHCP handing out addresses to the lab machines.
- Built a Windows domain with users, groups and Group Policy, and saw that the audit policy decides what the SIEM can alert on.
- Deployed Wazuh as a SIEM and collected logs from Windows machines and from a pfSense firewall over syslog.
- Read Windows security events (4625, 4776, 4648) and traced how they became Wazuh alerts.
- Cut alert noise by separating alerts from raw events and filtering by severity.
- Wrote and tested a custom detection rule with a threshold: it fires on 5 or more denied attempts within 60 seconds, and stays quiet on 1-2.
- Mapped detections to MITRE ATT&CK, and found the technique ID had changed on MITRE's current site.
- Built a custom one-screen Wazuh dashboard with severity tiles, a severity timeline, top rules, vulnerabilities and MITRE ATT&CK charts.

## What's in the lab

| Machine | Role |
|---|---|
| pfSense | Firewall, router and DHCP for the lab network (172.30.1.0/24), LAN gateway `172.30.1.1` |
| Domain controller | Windows Server 2022, Active Directory for the `lab.local` domain, at `172.30.1.10` |
| Windows 11 Enterprise | Domain-joined workstation with the Wazuh agent |
| Wazuh server | SIEM that collects and alerts on logs from the others (`wazuh-server`, at `172.30.1.24`) |
| Lab switch | Debian VM running Open vSwitch, connecting pfSense and the lab machines |

![Lab network topology](screenshots/network-topology.png)

## Part 1: Network and Active Directory

**pfSense DHCP:** pfSense hands out addresses on the LAN (`172.30.1.0/24`) from a pool of `172.30.1.20` to `172.30.1.50`.

![pfSense DHCP address pool](screenshots/pfsense-dhcp-pool.png)

**Domain controller:** Windows Server 2022 running Active Directory for `lab.local`, with the Windows 11 machine joined to it.

**Users and groups**

I built an Active Directory structure modelled on a small company, with departments, user accounts and service accounts:

- A `Lab` OU with sub-OUs for IT, HR, Finance, Computers, Service Accounts and Security Groups.
- Security groups for IT, HR, Finance and RDP-Users.
- Standard users: `john.smith` and `david.lee` (both in the IT OU), `sarah.jones` (HR OU), `mike.wilson` (Finance OU) and `loren.kwok` (directly in the `Lab` OU). Only the built-in Administrator is in Domain Admins.
- Service Accounts OU: two placeholder accounts, `svc.backup` and `svc.sql`. Both are members of Domain Users only, so they have no extra privileges.
- `john.smith`, `david.lee`, `sarah.jones`, `mike.wilson`, `svc.backup` and `svc.sql` have "password never expires" set for lab convenience.

**Group Policy**

Group Policy is how a Windows domain pushes the same settings to every machine. I used it for three things:

- **Password and lockout rules:** at least 8 characters, and an account locks for 15 minutes after 5 wrong passwords.
- **Remote Desktop:** lets `john.smith` and `david.lee` connect over RDP, and opens the firewall for it.
- **Audit logging:** tells Windows which events to record. This decides what Wazuh can see, because Wazuh can only alert on events Windows actually logs.

Audit logging took two fixes, both found by testing:

1. During a simulated brute force, the domain controller wasn't recording failed logons. I turned on logon auditing (success and failure), and after that the failed logons (event 4625) reached Wazuh and the alert fired.
2. Creating a user and adding it to Domain Admins left no record at all. I turned on a standard set of audit settings on the domain controller, covering logons, account and group changes, new processes, directory changes, policy changes and use of admin privileges. I checked them with `auditpol /get /category:*`, repeated the test, and Wazuh alerted on the new user (level 8) and the Domain Admins change (level 12).

![OU structure and security groups](screenshots/ou-structure.png)

![Group Policy Management, policies linked to lab.local](screenshots/group-policy-management.png)

## Part 2: Adding a Switch

To practice switching, I added a virtual switch between pfSense and the lab machines. It is a Debian VM running Open vSwitch, with one port per machine: port 1 goes to pfSense, port 2 to the domain controller, port 3 to Wazuh, port 4 to the n8n VM (used in my AI triage project) and port 5 to Windows 11. Ports 2 to 5 are on VLAN 10, and Rapid Spanning Tree (RSTP) is turned on.

A VLAN splits one switch into separate networks, and each port is assigned to one. I put every lab machine's port into VLAN 10 with one command per port:

```
sudo ovs-vsctl add-port br0 port2 tag=10
```

`br0` is the switch, and `tag=10` puts that port in VLAN 10. The port to pfSense (port 1) carries VLAN 10 untagged, so pfSense needed no changes.

I used VLAN 10 as the lab's main network. Every lab machine is on the same subnet and talks to pfSense as its gateway, so they all belong together in one VLAN. Giving that network a VLAN number, instead of leaving the switch flat, is how real networks are set up, and it means I can later add another VLAN to separate some machines without rewiring anything.

To check it, I pinged pfSense from each lab machine in turn:

```
ping 172.30.1.1
```

Between pings, I watched the switch's MAC address table with `sudo ovs-appctl fdb/show br0`. Each time I ran a ping, that machine's port showed up in the table. By the end, the switch had learned one machine on each port, all on VLAN 10:

![Switch MAC address table](screenshots/switch-mac-table.png)

Spanning Tree stops loops between switches, which could otherwise flood the network with copies of the same traffic. I turned on Rapid Spanning Tree (RSTP) and set this switch as the root bridge with a low priority, so the central switch stays the root even if I add more switches later:

```
sudo ovs-vsctl set bridge br0 rstp_enable=true other_config:rstp-priority=4096
```

Then I checked the port states with `sudo ovs-appctl rstp/show br0`. All five ports are forwarding:

![RSTP port roles and states](screenshots/switch-rstp-ports.png)

## Part 3: Wazuh and log collection

- **Wazuh:** installed from the Wazuh virtual appliance, with agents on the Windows machines.
- **pfSense logs into Wazuh:** pfSense sends its logs to Wazuh over syslog (UDP port 5514). I confirmed the logs were arriving with `tcpdump`, then saw them in the dashboard.

## Part 4: Detection tests

### Test 1: failed logons (brute force)

I ran a command on Windows 11 that tries to log in with a fake account:

```
net use \\localhost\C$ /user:fakeuser wrongpassword
```

Windows logged the failed logon, and Wazuh raised a level 5 alert ("Logon Failure - Unknown user or bad password", rule 60122) for each attempt. This matches MITRE ATT&CK T1110 (Brute Force).

Raw Windows events (4648, 4776 and 4625) as Wazuh received them:

![Raw events for the failed logon](screenshots/brute-force-raw-events.png)

The alerts they produced:

![Rule 60122 alerts](screenshots/brute-force-alerts.png)

### Test 2: clearing the event log

Attackers clear logs to hide what they did (MITRE ATT&CK T1685.005, "Clear Windows Event Logs", tactic Defense Impairment). I tested two cases.

**Case 1: a standard user tries to clear the log.** Windows says "Access is denied". Wazuh only gives each denial a low-level alert (rule 60107, level 4), which is easy to miss. I wrote a custom rule that raises a level 10 alert when this happens 5 times within 60 seconds:

```xml
<rule id="100100" level="10" frequency="5" timeframe="60">
  <if_matched_sid>60107</if_matched_sid>
  <description>Repeated denied privileged operations - possible log tampering attempt</description>
  <mitre><id>T1070.001</id></mitre>
</rule>
```

The alerts below show the denied attempts (rule 60107) building up until rule 100100 fires. This capture is from the domain controller, and the same rule fired earlier on the Windows 11 machine. There, bursts of only 1-2 denied attempts did not trigger it.

![Denied attempts and rule 100100](screenshots/rule-100100-alert.png)

I ran this test several times over the day. Rule 100100 fired 22 times in 24 hours, on both the Windows 11 machine and the domain controller. To check the MITRE tag, I added the `rule.mitre.id`, `rule.mitre.tactic` and `rule.mitre.technique` columns to the alerts table. Every 100100 alert carries T1070.001 (Clear Windows Event Logs, Defense Evasion):

![Rule 100100 alerts with MITRE columns](screenshots/rule-100100-mitre-columns.jpg)

The rule's details in the Wazuh dashboard confirm the settings and the MITRE mapping:

![Rule 100100 details](screenshots/rule-100100-details.png)

**A note on the MITRE ID.** The current ID for this technique is **T1685.005** ("Disable or Modify Tools: Clear Windows Event Logs", tactic Defense Impairment). MITRE renumbered it in April 2026, when [ATT&CK v19](https://attack.mitre.org/resources/updates/updates-april-2026/) split the Defense Evasion tactic into Stealth and Defense Impairment. Wazuh's ATT&CK data still uses the older ID, T1070.001 (Defense Evasion), so that is the ID in my rule and in the alerts above.

![MITRE ATT&CK Clear Windows Event Logs](screenshots/mitre-clear-windows-event-logs.png)

**Case 2: an admin clears the log.** Wazuh's built-in rule 63103 ("The audit log was cleared") fired, so no custom rule was needed. The two logon alerts just before it show the elevated session:

![Rule 63103 audit log cleared](screenshots/log-cleared-alert.png)

## Reading the alerts

After each test, I went into the Wazuh dashboard to see which alerts appeared.

1. **Open the events view.** I reached the dashboard from my host browser through a VirtualBox port forward, then opened Threat Hunting and the Events tab.
2. **Pick the `wazuh-alerts-*` index.** The index pattern dropdown at the top switches between two views. `wazuh-alerts-*` holds only events that matched a rule, which is what an analyst works from. `wazuh-archives-*` holds every raw event (I enabled it with `logall`), so it is useful for investigation but produced more than 16,000 events in a day.
3. **Filter by severity.** Wazuh rule levels run from 0 to 15. The filter `rule.level >= 5` cut about 1,650 alerts down to 87.
4. **Search for a specific rule.** For example, `rule.id: 100100` shows only the alerts from my custom rule.
5. **Choose useful columns.** I kept the timestamp, agent name, rule description, rule level and rule ID, and added `rule.mitre.id`, `rule.mitre.tactic` and `rule.mitre.technique` to see the ATT&CK mapping.
6. **Expand an alert.** Opening a row shows the full event, such as the account name, logon type and source address, which is how I traced the 4648, 4776 and 4625 events from the brute-force test.

To make the dashboard readable, I added two new filters, `NOT rule.groups: authentication_success` and `NOT rule.mitre.id: T1078`. They filter out the successful-logon alerts (Valid Accounts), so the MITRE chart and the totals show the events worth looking at:

![Filtered Threat Hunting dashboard](screenshots/dashboard-filtered.jpg)

Two things stood out in the alerts list:
- Successful Windows logons are mapped to T1078 (Valid Accounts) at a low level and dominate the MITRE chart. They aren't meaningful on their own, so I filter them out.
- Wazuh's Vulnerability Detector flagged a critical CVE on the Windows 11 build. That is a patching finding from a scan, not an attack.

### A custom overview dashboard

The default Wazuh dashboards spread the information over several pages, so I built my own one-screen overview (Visualize and Dashboards in the Wazuh dashboard):

- **Noise filter.** Routine Windows user logoff alerts (rule 60137) made up about half of all alerts, so a dashboard-wide filter hides them.
- **Severity tiles.** Alert counts split by rule level into Critical (12+), High (7-11) and Low (0-6).
- **Alert volume by severity.** A timeline with bars stacked by severity, so a spike shows what kind of alerts caused it.
- **Top vulnerabilities.** One row per CVE with the number of affected machines, from the Vulnerability Detector.
- **Top rules.** Which rules fired most, with their ID and level. My custom rule 100100 sits at the top by level.
- **MITRE ATT&CK techniques and tactics.** Horizontal bars, so the names are readable.

![Custom Wazuh overview dashboard](screenshots/custom-dashboard.png)

The tactics chart shows four tactics with almost the same count. That is because Wazuh maps one technique, Valid Accounts (successful logons), to four tactics at once, so each logon counts four times.

## Skills gained

Building and testing this lab gave me hands-on practice with the core tools and tasks of SOC work:

- **Network and virtual machine setup:** building the lab's VMs in VirtualBox, and setting up pfSense for firewall, routing and DHCP
- **Switching:** adding a virtual switch with Open vSwitch, with VLANs and Rapid Spanning Tree
- **Active Directory:** OUs, users, security groups and Group Policy
- **Windows audit policy:** choosing what Windows logs, and checking it with `auditpol`
- **SIEM (Wazuh):** agent deployment, syslog collection and custom dashboard creation
- **Detection engineering:** writing and testing a custom threshold rule
- **Alert analysis:** tracing Windows security events (4625, 4776, 4648) to alerts
- **MITRE ATT&CK:** mapping detections to techniques and tactics
