// pdfscan YARA rules. Used only when yara-python is installed.
// meta.severity: info | low | medium | high | critical

rule PDF_JS_HeapSpray
{
    meta:
        description = "Heap-spray style %u shellcode inside JavaScript"
        severity = "critical"
    strings:
        $u = /(%u[0-9a-fA-F]{4}){16,}/
        $nop = "%u9090%u9090" nocase
    condition:
        any of them
}

rule PDF_JS_KnownExploitCalls
{
    meta:
        description = "API calls used by known Acrobat exploits"
        severity = "critical"
    strings:
        $a = "util.printf" nocase
        $b = "Collab.getIcon" nocase
        $c = "collectEmailInfo" nocase
        $d = "media.newPlayer" nocase
        $e = "spell.customDictionaryOpen" nocase
    condition:
        any of them
}

rule PDF_Launch_Cmd
{
    meta:
        description = "Launch action pointing to a shell or script host"
        severity = "critical"
    strings:
        $l = "/Launch"
        $c1 = "cmd.exe" nocase
        $c2 = "powershell" nocase
        $c3 = "mshta" nocase
        $c4 = "/bin/sh"
        $c5 = "wscript" nocase
    condition:
        $l and any of ($c*)
}

rule PDF_Embedded_PE
{
    meta:
        description = "Windows PE header (MZ ... PE) inside the data"
        severity = "critical"
    strings:
        $dos = "This program cannot be run in DOS mode"
    condition:
        $dos
}
