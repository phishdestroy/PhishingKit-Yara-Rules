rule PK_Aruba_santox : Aruba
{
    meta:
        description = "Phishing Kit impersonating Aruba S.p.A."
        licence = "AGPL-3.0"
        author = "Thomas 'tAd' Damonneville"
        reference = ""
        date = "2026-11-20"
        comment = "Phishing Kit - Aruba - 'By SANTOX'"

    strings:
        $zip_file = { 50 4b 03 04 }
        $spec_dir = "CONFIGS"
        $spec_dir2 = "PARTS"
        $spec_dir3 = "UTILS"
        $spec_file1 = "_getIp.php"
        $spec_file2 = "_Config.php"
        $spec_file3 = "aruba.css"
        $spec_file4 = "otp_err.php"
        $spec_file5 = "rout.php"

    condition:
        uint32(0) == 0x04034b50 and
        $zip_file and
        all of ($spec_dir*) and
        // check for file
        all of ($spec_file*)
}
