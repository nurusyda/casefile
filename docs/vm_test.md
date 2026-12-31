# CaseFile test on a virtual machine

**The idea:** you change a Windows virtual machine. CaseFile investigates it
without knowing what you changed. Then you compare.

| Part | What you do | Time |
|---|---|---|
| 1 | Build the virtual machine | 1 to 2 hours, mostly waiting |
| 2 | Make secret changes | 30 minutes |
| 3 | Collect and investigate | 1 to 2 hours, mostly waiting |
| 4 | Compare | 20 minutes |

**Rule that makes the test count:** your list of changes stays on paper or your
phone. Never in a file on your PC, never in the VM, never in a chat with Claude,
until part 4. You may know the answers. CaseFile and whoever fixes it must not.

---

## Part 1. Build the virtual machine

1. Check that drive `C:` has at least **150 GB free**.
2. Install **VirtualBox** from <https://www.virtualbox.org/wiki/Downloads>.
3. Download the **Windows 11 Enterprise** evaluation ISO (free for 90 days,
   asks you to register):
   <https://www.microsoft.com/en-us/evalcenter/evaluate-windows-11-enterprise>
4. Your laptop has 8 GB of memory. Close other programs. To free the memory
   Ubuntu uses, run `wsl --shutdown` in Windows PowerShell. **This ends any open
   Claude chat.**
5. In VirtualBox, click **New**:
   - Name: `casefile-test`
   - ISO: the file from step 3. Tick **Skip unattended installation**.
   - Memory: `4096 MB`. Processors: `2`. Disk: `64 GB`, type **VDI**.
6. Start it and install Windows. At the Microsoft sign-in screen choose
   **Sign-in options**, then **Domain join instead**, and make a local account.
7. So you can copy and paste into the VM: in the VM window menu choose
   **Devices → Insert Guest Additions CD image**, run the installer inside the
   VM, restart it, then set **Devices → Shared Clipboard → Bidirectional**.
8. In the VM, right-click Start, open **Terminal (Admin)**, and paste this. It
   turns on the logs a company computer usually keeps.

```powershell
# No disk encryption: CaseFile cannot read an encrypted disk
reg add HKLM\SYSTEM\CurrentControlSet\Control\BitLocker /v PreventDeviceEncryption /t REG_DWORD /d 1 /f
manage-bde -off C:

# Logging
wevtutil sl Microsoft-Windows-TaskScheduler/Operational /e:true
wevtutil sl Security /ms:209715200
auditpol /set /subcategory:"Security System Extension" /success:enable
auditpol /set /subcategory:"Other Object Access Events" /success:enable
auditpol /set /subcategory:"User Account Management" /success:enable
auditpol /set /subcategory:"Security Group Management" /success:enable
auditpol /set /subcategory:"Process Creation" /success:enable
$ps = "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell"
reg add "$ps\ModuleLogging" /v EnableModuleLogging /t REG_DWORD /d 1 /f
reg add "$ps\ModuleLogging\ModuleNames" /v * /t REG_SZ /d * /f
reg add "$ps\ScriptBlockLogging" /v EnableScriptBlockLogging /t REG_DWORD /d 1 /f

# Remote PowerShell (one of the possible secret changes uses it)
Enable-PSRemoting -SkipNetworkProfileCheck -Force
```

9. Run `manage-bde -status C:` until it says **Fully Decrypted**.
10. Restart the VM. **Do not take any VirtualBox snapshots**, now or later: the
    collection step would then read an old copy of the disk.

---

## Part 2. Secret changes

- Let chance choose, so your own habits don't. In the VM, this prints 6 numbers
  from the list below:

```powershell
Get-Random -InputObject (1..13) -Count 6
```

- Add **1 change of your own** that is not on the list.
- Invent your own names. One word, no spaces. Make them look boring, not like
  `evil` or `hack`.
- Also do **3 normal things** from the second list. CaseFile should not call
  these attacks.
- Write down, on paper or your phone: number, name you used, and the time in UTC.
  This shows the time: `(Get-Date).ToUniversalTime().ToString("HH:mm")`
- Open **Terminal (Admin)** in the VM. Set the name first each time, for example
  `$n = "PrinterHelper"`, then paste the command.
- If Windows blocks a command, pick another and note that it was blocked.
- When you finish, wait 5 minutes. **Leave the VM running.**

### Changes to choose from

**1. Scheduled task**
```powershell
schtasks /create /tn "$n" /tr "cmd.exe /c echo hi >> C:\Users\Public\$n.txt" /sc onlogon /ru SYSTEM
schtasks /run /tn "$n"
```

**2. Service**
```powershell
Copy-Item C:\Windows\System32\whoami.exe "C:\Users\Public\$n.exe"
sc.exe create $n binPath= "C:\Users\Public\$n.exe" start= auto
```

**3. Run key (starts at logon)**
```powershell
New-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run -Name $n -Value "C:\Users\Public\$n.exe"
```

**4. Start-up folder**
```powershell
Copy-Item C:\Windows\System32\whoami.exe "C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\$n.exe"
```

**5. New administrator account**
```powershell
net user $n "Test-Pass-12345" /add
net localgroup Administrators $n /add
```

**6. Run a program from a temporary folder**
```powershell
Copy-Item C:\Windows\System32\whoami.exe "C:\Windows\Temp\$n.exe"
& "C:\Windows\Temp\$n.exe"
```

**7. Download a file**
```powershell
Invoke-WebRequest https://example.com -OutFile "C:\Users\Public\$n.txt" -UseBasicParsing
```

**8. Hidden, encoded PowerShell**
```powershell
$b = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Set-Content C:\Users\Public\$n.txt ok"))
powershell.exe -WindowStyle Hidden -EncodedCommand $b
```

**9. Remote PowerShell command**
```powershell
Invoke-Command -ComputerName localhost -ScriptBlock { Start-Process cmd.exe -ArgumentList "/c echo hi > C:\Users\Public\$using:n.txt" }
```

**10. WMI subscription (a quieter way to stay)**
```powershell
$f = New-CimInstance -Namespace root\subscription -ClassName __EventFilter -Property @{Name="$n"; EventNameSpace='root\cimv2'; QueryLanguage='WQL'; Query="SELECT * FROM __InstanceModificationEvent WITHIN 3600 WHERE TargetInstance ISA 'Win32_PerfFormattedData_PerfOS_System'"}
$c = New-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer -Property @{Name="$n"; CommandLineTemplate="cmd.exe /c echo hi"}
New-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding -Property @{Filter=[Ref]$f; Consumer=[Ref]$c}
```

**11. Give a file a false old date**
```powershell
Copy-Item C:\Windows\System32\whoami.exe "C:\Users\Public\$n.dll"
(Get-Item "C:\Users\Public\$n.dll").CreationTime = "2019-03-04 10:00"
(Get-Item "C:\Users\Public\$n.dll").LastWriteTime = "2019-03-04 10:00"
```

**12. Run a program, then delete it**
```powershell
Copy-Item C:\Windows\System32\whoami.exe "C:\Users\Public\$n.exe"
& "C:\Users\Public\$n.exe"
Remove-Item "C:\Users\Public\$n.exe"
```

**13. Clear a log**
```powershell
wevtutil cl Application
```

### Normal things (pick 3)

- Install a well-known program, for example 7-Zip.
- Write a document and save it.
- Browse a few news websites.
- Add a normal (not administrator) user account.
- Create a scheduled task that copies Documents to a backup folder.

---

## Part 3. Collect and investigate

1. In **Windows PowerShell** (not in the VM), copy the memory **while the VM is
   still running**:

```powershell
mkdir C:\vmtest
& "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" debugvm "casefile-test" dumpvmcore --filename C:\vmtest\memory.elf
```

2. **In the VM**, shut down completely:

```powershell
shutdown /s /t 0
```

3. Open a normal **Ubuntu terminal** (not the Claude prompt, because it will ask
   for your password). Run:

```bash
cd ~/casefile
bash scripts/vm_intake.sh "/mnt/c/Users/Lenovo/VirtualBox VMs/casefile-test/casefile-test.vdi" /mnt/c/vmtest/memory.elf TEST-01
```

4. Every line under "Check before you run" should say `ok`. If one says
   `MISSING`, stop and ask for help. Do not run the investigation yet.
5. Run the investigation. It takes a long time and uses your Claude plan (the
   last blind run took 189 AI turns):

```bash
CASEFILE_BLIND=1 bash ralph.sh ~/cases/TEST-01
```

6. Open the report:

```bash
explorer.exe "$(wslpath -w ~/cases/TEST-01/reports/report.html)"
```

**Do not change any CaseFile code between this run and part 4.**

### If the virtual machine is on another computer

Do parts 1 and 2 there, with VirtualBox. Only two files have to reach the laptop.

1. Copy the memory (step 1 above), then shut down the VM (step 2).
2. Copy these to a USB drive formatted **exFAT or NTFS** (FAT32 cannot hold
   files over 4 GB). Use a drive of 64 GB or more.
   - `C:\vmtest\memory.elf`
   - `C:\Users\<your name there>\VirtualBox VMs\casefile-test\casefile-test.vdi`
3. On the laptop, copy both into `C:\vmtest\`. Keep about 100 GB free.
4. Continue at step 3, with this command in place of the one there:

```bash
bash scripts/vm_intake.sh /mnt/c/vmtest/casefile-test.vdi /mnt/c/vmtest/memory.elf TEST-01
```

---

## Part 4. Compare

Fill one row for each of your 7 changes. You know the answers, so be strict: a
change counts only if the report names the thing you made (your name, file or
command). "It said something suspicious happened around then" does not count.

| # | What you did | In "Everything created or set to start"? | In the AI's findings? | Proven? | What it got wrong |
|---|---|---|---|---|---|
| | | | | | |

Then count:

- **Found:** changes that appear in the findings, out of 7.
- **Missed:** the rest.
- **False alarms:** normal things, or parts of the setup, that a finding calls an
  attack.

Keep these three numbers, even if they are bad. They are the first honest score
CaseFile has, and the only way to show that a later change made it better.

**What to expect:** some misses. The code list cannot see a false file date or a
deleted program. The AI may still find these with its other tools. That is what the test is for.

**For the next test,** use a new VM, new names and a new case name. After you
fix CaseFile for a miss, the same VM no longer proves anything.
