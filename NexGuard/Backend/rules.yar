rule EICAR_Test_File
{
    meta:
        description = "The standard EICAR antivirus test string (harmless, used for testing)"
    strings:
        $e = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $e
}

rule Suspicious_PowerShell_Words
{
    meta:
        description = "Contains words often used to download and run hidden code"
    strings:
        $a = "DownloadString" nocase
        $b = "Invoke-Expression" nocase
        $c = "-EncodedCommand" nocase
        $d = "FromBase64String" nocase
    condition:
        any of them
}

rule Suspicious_Download_And_Run_Commands
{
    meta:
        description = "Contains Windows commands often abused to download or hide payloads"
    strings:
        $a = "certutil -urlcache" nocase
        $b = "bitsadmin /transfer" nocase
        $c = "mshta http" nocase
        $d = "regsvr32 /s /n /u /i:http" nocase
    condition:
        any of them
}
