"""smbclient.py's own output, read off impacket's SMB server in the runner image (smbclient.py
0.13.1, 2026-12-09): one run per entry, the commands the ones tools/fileread.py builds, given
with -inputfile. Nothing here is a lab's: that server takes any login. What it shows is how the
tool frames a file it read, and how it says it read nothing. The stderr was empty each time."""

# name -> what the tool printed (its commands are ShareFile(**file).command())
RUNS = {
    'READ': {
        'file': {'share': 'share', 'path': 'finance\\passwords.txt'},
        'exit': 0,
        'stdout': 'Impacket v0.13.1 - Copyright Fortra, LLC and its affiliated companies \n\n[*] Executing commands from /tmp/fx/cmds.txt\n# use share\n # cat finance\\passwords.txt\n admin\nP@ssw0rd-2\n\n# exit\n ',
        'stderr': '',
    },
    'MISSING': {
        'file': {'share': 'share', 'path': 'finance\\no-such-file.txt'},
        'exit': 0,
        'stdout': 'Impacket v0.13.1 - Copyright Fortra, LLC and its affiliated companies \n\n[*] Executing commands from /tmp/fx/cmds.txt\n# use share\n # cat finance\\no-such-file.txt\n [-] SMB SessionError: code: 0xc000000f - STATUS_NO_SUCH_FILE - {File Not Found} The file %hs does not exist.\n# exit\n ',
        'stderr': '',
    },
    'NOT_TEXT': {
        'file': {'share': 'share', 'path': 'finance\\big.bin'},
        'exit': 0,
        'stdout': 'Impacket v0.13.1 - Copyright Fortra, LLC and its affiliated companies \n\n[*] Executing commands from /tmp/fx/cmds.txt\n# use share\n # cat finance\\big.bin\n [-] Output cannot be correctly decoded, are you sure the text is readable ?\n# exit\n ',
        'stderr': '',
    },
    'NO_SHARE': {
        'file': {'share': 'nosuchshare', 'path': 'x.txt'},
        'exit': 0,
        'stdout': 'Impacket v0.13.1 - Copyright Fortra, LLC and its affiliated companies \n\n[*] Executing commands from /tmp/fx/cmds.txt\n# use nosuchshare\n [-] SMB SessionError: code: 0xc000003a - STATUS_OBJECT_PATH_NOT_FOUND - {Path Not Found} The path %hs does not exist.\n# cat x.txt\n [-] No share selected\n# exit\n ',
        'stderr': '',
    },
    'EMPTY': {
        'file': {'share': 'share', 'path': 'finance\\empty.txt'},
        'exit': 0,
        'stdout': 'Impacket v0.13.1 - Copyright Fortra, LLC and its affiliated companies \n\n[*] Executing commands from /tmp/fx/cmds.txt\n# use share\n # cat finance\\empty.txt\n \n# exit\n ',
        'stderr': '',
    },
    'REFUSED_DIR': {
        'file': {'share': 'share', 'path': 'finance'},
        'exit': 0,
        'stdout': 'Impacket v0.13.1 - Copyright Fortra, LLC and its affiliated companies \n\n[*] Executing commands from /tmp/fx/cmds.txt\n# use share\n # cat finance\n [-] SMB SessionError: code: 0xc00000ba - STATUS_FILE_IS_A_DIRECTORY - The file that was specified as a target is a directory, and the caller specified that it could be anything but a directory.\n# exit\n ',
        'stderr': '',
    },
    'SCRIPT': {
        'file': {'share': 'share', 'path': 'scripts\\reset.ps1'},
        'exit': 0,
        'stdout': 'Impacket v0.13.1 - Copyright Fortra, LLC and its affiliated companies \n\n[*] Executing commands from /tmp/fx/cmds.txt\n# use share\n # cat scripts\\reset.ps1\n  = ConvertTo-SecureString -String "Winter2026!" -AsPlainText -Force\n\n# exit\n ',
        'stderr': '',
    },
    'SPACED': {
        'file': {'share': 'share', 'path': 'finance\\users and passwords.txt'},
        'exit': 0,
        'stdout': 'Impacket v0.13.1 - Copyright Fortra, LLC and its affiliated companies \n\n[*] Executing commands from /tmp/fx/cmds.txt\n# use share\n # cat finance\\users and passwords.txt\n jdoe:Winter2026!\nsvc_sql:Sql-S3rver-1\n\n# exit\n ',
        'stderr': '',
    },
    'DEEPER': {
        'file': {'share': 'share', 'path': 'finance\\sub\\deploy.ps1'},
        'exit': 0,
        'stdout': 'Impacket v0.13.1 - Copyright Fortra, LLC and its affiliated companies \n\n[*] Executing commands from /tmp/fx/cmds.txt\n# use share\n # cat finance\\sub\\deploy.ps1\n  = "CORP\\install"\n = ConvertTo-SecureString "Winter2026!" -AsPlainText -Force\nInvoke-Command -ComputerName dc01 -Credential (New-Object System.Management.Automation.PSCredential(, ))\n\n# exit\n ',
        'stderr': '',
    },
}
