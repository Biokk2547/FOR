/*
 * Rustopsy generic ransomware heuristics.
 * Behaviour-based rules (not family signatures): they catch common traits of
 * ransomware, so expect some false positives and confirm hits manually.
 * Add your own .yar files (e.g. from your threat-intel feed) for family detection.
 */

rule Ransom_Note_Text
{
    meta:
        description = "Text typical of a ransom note (encryption claim + payment/contact instructions)"
        severity = "high"
    strings:
        $c1 = "your files have been encrypted" ascii wide nocase
        $c2 = "all your files are encrypted" ascii wide nocase
        $c3 = "your network has been" ascii wide nocase
        $c4 = "files are encrypted" ascii wide nocase
        $c5 = "your important files" ascii wide nocase
        $c6 = "we have downloaded" ascii wide nocase
        $p1 = "bitcoin" ascii wide nocase
        $p2 = "monero" ascii wide nocase
        $p3 = "tor browser" ascii wide nocase
        $p4 = ".onion" ascii wide nocase
        $p5 = "decryptor" ascii wide nocase
        $p6 = "decryption key" ascii wide nocase
        $p7 = "private key" ascii wide nocase
    condition:
        1 of ($c*) and 2 of ($p*)
}

rule Recovery_Inhibition_Commands
{
    meta:
        description = "Commands that delete shadow copies / backups or disable Windows recovery"
        severity = "high"
    strings:
        $v1 = "vssadmin delete shadows" ascii wide nocase
        $v2 = "vssadmin.exe delete shadows" ascii wide nocase
        $v3 = "shadowcopy delete" ascii wide nocase
        $v4 = "resize shadowstorage" ascii wide nocase
        $w1 = "wbadmin delete catalog" ascii wide nocase
        $w2 = "wbadmin delete systemstatebackup" ascii wide nocase
        $b1 = "recoveryenabled no" ascii wide nocase
        $b2 = "bootstatuspolicy ignoreallfailures" ascii wide nocase
        $m1 = "Win32_ShadowCopy" ascii wide nocase
    condition:
        any of them
}

rule Crypto_With_File_Enumeration
{
    meta:
        description = "PE that references both encryption APIs and file enumeration APIs"
        severity = "medium"
    strings:
        $c1 = "CryptEncrypt" ascii
        $c2 = "BCryptEncrypt" ascii
        $c3 = "CryptImportKey" ascii
        $c4 = "BCryptImportKeyPair" ascii
        $c5 = "CryptGenKey" ascii
        $e1 = "FindFirstFileW" ascii
        $e2 = "FindFirstFileExW" ascii
        $e3 = "FindNextFileW" ascii
        $e4 = "GetLogicalDrives" ascii
    condition:
        uint16(0) == 0x5A4D and 1 of ($c*) and 2 of ($e*)
}

rule Targeted_Extension_List
{
    meta:
        description = "Executable embedding a long list of user-data file extensions (target list)"
        severity = "medium"
    strings:
        $x01 = ".docx" ascii wide nocase
        $x02 = ".xlsx" ascii wide nocase
        $x03 = ".pptx" ascii wide nocase
        $x04 = ".pdf" ascii wide nocase
        $x05 = ".jpg" ascii wide nocase
        $x06 = ".sql" ascii wide nocase
        $x07 = ".mdb" ascii wide nocase
        $x08 = ".bak" ascii wide nocase
        $x09 = ".vmdk" ascii wide nocase
        $x10 = ".psd" ascii wide nocase
        $x11 = ".dwg" ascii wide nocase
        $x12 = ".accdb" ascii wide nocase
        $x13 = ".odt" ascii wide nocase
        $x14 = ".pst" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and 10 of ($x*)
}

rule Service_And_Process_Killing
{
    meta:
        description = "Stops backup/database/security services before encryption"
        severity = "medium"
    strings:
        $s1 = "net stop" ascii wide nocase
        $s2 = "sc config" ascii wide nocase
        $s3 = "taskkill /f /im" ascii wide nocase
        $t1 = "sql" ascii wide nocase
        $t2 = "veeam" ascii wide nocase
        $t3 = "backup" ascii wide nocase
        $t4 = "msexchange" ascii wide nocase
    condition:
        2 of ($s*) and 2 of ($t*)
}
