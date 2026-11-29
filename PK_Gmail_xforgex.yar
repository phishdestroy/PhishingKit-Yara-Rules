rule PK_Gmail_xforgex : GMail
{
    meta:
        description = "Phishing Kit - impersonating GMail"
        licence = "AGPL-3.0"
        author = "Thomas 'tAd' Damonneville"
        reference = ""
        date = "2026-10-27"
        comment = "Phishing Kit - GMail - 'xforgexcoder@gmail.com'"

    strings:
        // the zipfile working on
        $zip_file = { 50 4b 03 04 }
        $spec_dir = "gmail_livepanel_v2.0"
        $spec_dir2 = "redirects"
        $spec_dir3 = "session"
        $spec_file = "merauth.php"
        $spec_file2 = "last_update_id.txt"
        $spec_file3 = "devices.json"
        $spec_file4 = "redirect-checker.js"
        $spec_file5 = "gmail_ios_authzen.gif"

    condition:
        // look for the ZIP header
        uint32(0) == 0x04034b50 and
        // make sure we have a local file header
        $zip_file and 
        all of ($spec_dir*) and 
        // check for file
        all of ($spec_file*)
}
