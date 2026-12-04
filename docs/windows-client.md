# MiaoVPS Windows client

The Windows x64 archive contains the MiaoVPS command-line client and the
official Wintun driver. Keep `miaovps.exe` and `wintun.dll` in the same folder.
The source revision is recorded in `SOURCE-COMMIT.txt`.

Extract the archive and open PowerShell in its folder. Import the device file
as your normal Windows user, then validate it:

```powershell
.\miaovps.exe import 'C:\path\to\device.json'
.\miaovps.exe validate
.\miaovps.exe connect --full
```

Approve the Windows administrator prompt to create the adapter and routes.
The foreground command displays status; press Ctrl+C and wait for cleanup to
finish. Windows also supports `connect --full --bg` to run in the background.
To stop a background tunnel, open PowerShell as administrator in the same
folder and run `.\miaovps.exe disconnect`.

Full Tunnel routes IPv4 traffic and DNS through the tunnel and blocks public
IPv6 while connected. Recovery can temporarily fall back to direct routing;
it is not a kill switch. Each device needs its own configuration. The exported
JSON contains private keys and an access token: transfer and store it securely.

The client has been used on Windows with WSS. Network changes, system policy,
and coexistence with other VPNs or global proxies still require validation in
each environment. The driver license is in `WINTUN-LICENSE.txt`.
