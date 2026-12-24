# Connecting to a device on your own network

How to let a Portal connection (SSH, SFTP, VNC, a web interface, Proxmox and the other types) reach a device with a private address, such as a desktop PC, a NAS or a hypervisor on the same LAN as the Portal host. Needs Portal 1.29.0 or later.

This page is the how-to. The full rules are in the [README](../README.md) (search for "Devices on your own network") and in the [1.29.0 upgrade notes](upgrade-notes/v1.29.0.md).

## Why Portal says "Host not allowed"

By default a connection cannot point at a private address (10.x.x.x, 172.16.x.x to 172.31.x.x, 192.168.x.x, 100.64.x.x and the like). Portal is reachable from the internet, so without this rule anyone who can create a connection could use it to reach into the network behind it.

The owner of the Portal host can list the devices that connections may reach in the setting `CONNECTION_LAN_ALLOW`. It is a line in the `.env` file on the host, on purpose: there is no switch for it in Admin > Settings, which only shows it. Whoever can edit files as root on the Portal host can change it; that includes anyone with a root shell there.

## What you need

- Root (sudo) access on the Portal host, to edit `.env` and restart Portal.
- A Portal account with the role `admin` or `superadmin`, signed in through the browser. This account must own the connection (see step 4).
- The device's private IP address and the port of the service you want (22 for SSH, 5900 for VNC, 8006 for Proxmox, and so on).
- Portal running on a host that can reach the device.

## Steps

The examples use a PC at `192.168.1.50` with SSH on port 22. Replace them with your own address and port.

### 1. Check that the Portal host can reach the device

On the Portal host:

```
nc -zv 192.168.1.50 22
```

If `nc` is not installed, this does the same:

```
timeout 3 bash -c "</dev/tcp/192.168.1.50/22" && echo open
```

If the check fails, fix that first (the service is not running on the device, a firewall on the device, a wrong address). Portal cannot reach what its host cannot reach.

### 2. Add the device to `.env`

Open `.env` in Portal's install directory (the directory that holds `server.py`) and add or extend the line:

```
CONNECTION_LAN_ALLOW=192.168.1.50:22
```

Several entries are separated by commas or spaces, all on the one line:

```
CONNECTION_LAN_ALLOW=192.168.1.50:22, 192.168.1.50:5900, 192.168.1.60:8006
```

| Entry | Allows |
|---|---|
| `192.168.1.50:22` | one device, one port |
| `192.168.1.50` | one device, every port |
| `192.168.1.0/24:22` | every device from 192.168.1.0 to 192.168.1.255, port 22 only |
| `192.168.1.0/24` | every device in that network, every port |
| `[fd00::5]:8006` | an IPv6 address with a port |

**An entry with a port allows that port only.** A device listed as `192.168.1.50:7000` is still refused for SSH on port 22: add `192.168.1.50:22` as well. This is the most common reason a listed device is still refused.

Three ways to write an entry that does not mean what it looks like:

- **A device address with a `/prefix` is a whole network.** `192.168.1.50/24` is read as 192.168.1.0/24, every device in it, without a warning. Write a single device without a prefix.
- **An IPv6 address with a port needs brackets.** `fd00::5:8006` is not rejected: it is read as the address `fd00::5:8006` with every port allowed. Write `[fd00::5]:8006`.
- **Names are not accepted.** An entry must be an IP address or a network. `mypc.lan:22` is ignored.

For a web interface, the port is the one in its URL (80 for `http://`, 443 for `https://` when none is written). Portal also checks every redirect and every request the page makes, so if the interface redirects from http to https, or loads parts from another port or another private device, list those too, or list the device without a port.

Prefer one address with one port per service. A whole network also covers devices you did not have in mind.

### 3. Restart Portal

The setting is read only when Portal starts:

```
sudo systemctl restart portal
```

This assumes the systemd unit from Portal's setup (`portal.service`). A restart drops every open terminal, remote desktop and live stream for everyone, so pick a quiet moment. People stay signed in, and services that Portal manages as their own systemd units keep running.

Then check the log:

```
sudo journalctl -u portal --since "2 min ago" | grep -E "LAN targets|CONNECTION_LAN_ALLOW"
```

What the lines mean:

| Log line | Meaning |
|---|---|
| `LAN targets for connections: 1 entry from CONNECTION_LAN_ALLOW` (or `N entries`) | That many entries are in force. Check that the number is the one you expect. |
| `CONNECTION_LAN_ALLOW: entry '...' ignored (reason)` | The entry was not accepted and does not count. |
| `CONNECTION_LAN_ALLOW: entry '...' kept, but ...` | The entry counts, but probably not as you meant it (the IPv6 case above). |
| no line at all | The setting is empty or was not read: check the spelling and that you edited the `.env` of the running install. |

Administrators can also see the count in **Admin > Settings**, as the read-only line "LAN targets for connections" (it reads "off" when nothing is listed). A superadmin sees the entries too.

### 4. Create or re-save the connection as an administrator

Signed in through the browser as an `admin` or `superadmin`, create the connection, or edit your existing one, with the device's private address as host. **Fill in the port**, the same one the entry allows, and save.

This save is what approves the connection for the listed address:

- **A connection saved before the entry existed must be saved again**, by its owner. Open it, check host and port, save. An administrator cannot do this for a connection someone else owns: the owner has to be an administrator and save it.
- **Editing the host, port, type or web address (URL) of the connection later ends the approval.** Saving it again earns it back, as long as the new target is listed.
- **If the host is a name, it must resolve at the moment you save.** A connection saved while the name did not resolve gets no approval; save it again once it does.

### 5. Open it

Open the connection as usual. For SSH and SFTP, Portal first shows the device's host key fingerprint: compare it with the device's, then accept it. Only the owner can accept a host key, so open the connection once yourself before the people you share it with try.

Portal checks the address again every time the connection is opened. If opening is refused with "Host not allowed", see Troubleshooting. Any other failure is between Portal and the device: a wrong or missing username, a password or key the device does not accept, or a firewall on the device. The device sees the connection coming from the Portal host's LAN address, which helps when you read the device's own log.

## Troubleshooting

An administrator signed in through the browser gets the long message, `Host not allowed. Private addresses need an entry in CONNECTION_LAN_ALLOW in .env`, for every refused target. Everyone else gets `Host not allowed`.

| What you see | Likely cause | What to do |
|---|---|---|
| The long message when saving | The address is not listed, or it is listed with a different port | Add `address:port` for the port this connection uses, restart, save again |
| The same, and the entry is in `.env` | Portal was not restarted, or the entry was ignored | Restart; read the start-up log lines described in step 3 |
| The same, and the port field is empty | An empty port may not be matched to an entry that names a port | Fill in the port on the connection |
| The same, for the Portal host's own address or name | Never allowed, whatever is listed | A connection cannot target the machine Portal runs on |
| The same for every listed device, although the log shows the entries | Portal could not read its host's own network addresses, and then refuses all LAN targets | Look for a warning that starts with `Own addresses` in the log |
| `Host not allowed` with no hint | You are not an administrator, or you are saving through an API key with limited permissions (a scoped key) | Ask an administrator to create the connection in the browser and share it with you |
| Saving works, opening is refused with "Host not allowed" | The connection has no approval for its current target, or its owner is no longer an administrator | The owner saves it again as an administrator; check the owner's role |
| A name (not an IP address) is refused | A private address the name resolves to is not listed for that port, or the name did not resolve when the connection was saved | Use the IP address, or list every private address the name resolves to; save again once the name resolves |
| A web interface saves but shows an error or a blank page | It redirects to, or loads from, a port or private address that is not listed | List that port or address too, or list the device without a port |
| `Permission denied` when opening an SSH connection | The device refused the login; the address policy already passed | Check the username, the password or key stored on the connection, and whether the device accepts passwords at all (see below) |
| It times out | The Portal host cannot reach the device on that port | Repeat step 1 |

**SSH logins that are refused.** Look at the device's SSH log while you try (`journalctl -u sshd` or `-u ssh` on most Linux systems). `Invalid user` with nothing after it means the connection has no username. A connection that closes for a valid user with no `Failed password` line means Portal never offered a password or key the device takes: either the connection has neither stored and is not set to ask, or the device accepts keys only (`sudo sshd -T | grep -i passwordauthentication`). In that case attach an SSH key to the connection and add its public key to `~/.ssh/authorized_keys` of that user on the device.

## Never reachable

Whatever `CONNECTION_LAN_ALLOW` lists, a connection cannot reach:

- loopback (`127.0.0.1`, `localhost`, `::1`), link-local, multicast or the unspecified address,
- cloud metadata addresses (`169.254.169.254` and the like),
- any address or host name of the machine Portal runs on.

Entries that are not an IP address or network, that lie outside the private-use ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, IPv6 fc00::/7), or that are broader than /8 (IPv4) or /48 (IPv6), are ignored with a warning in the start-up log.

## Before you list a device

Listing a device opens a path from the internet-facing Portal into your network. Know what that means:

- **Everyone the connection is shared with can use it**, whatever their own role. Share it only with people you would let onto that device.
- **A shell is a stepping stone.** Someone with an SSH session on a listed device can go on from it to anything that device can reach. Portal does not control that.
- **The device cannot tell people apart.** Every session arrives from the Portal host's address; who did what is in Portal's audit log, not the device's.
- **Other administrators can probe the list.** An administrator who is not a superadmin cannot read the entries, but can find out what is listed by trying to save connections.
- **Wide ranges cover more than you expect.** `172.16.0.0/12` includes the usual Docker and libvirt networks on the Portal host.

Creating a connection to a listed address, or changing its target, is written to the audit log as `connection.lan_target` (who and which connection; no address).

To take a device off again, remove its entry from `.env` and restart Portal. Connections to it stay stored but are refused when opened, unless another entry (a network, or the device without a port) still covers it.
