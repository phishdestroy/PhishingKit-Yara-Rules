rule PK_SwissPost_mrcoder : SwissPost
{
    meta:
        description = "Phishing Kit impersonating SwissPost"
        licence = "AGPL-3.0"
        author = "Thomas Damonneville"
        reference = ""
        date = "2026-11-03"
        comment = "Phishing Kit - SwissPost - 'TELEGRAM  : @mr_coder_x1'"

    strings:
        // the zipfile working on
        $zip_file = { 50 4b 03 04 }
        // specific directory found in PhishingKit
        $spec_dir = "app"
        $spec_dir2 = "home"
        // specific file found in PhishingKit
        $spec_file = "set_captcha_session.php"
        $spec_file2 = "8time.php"
        $spec_file3 = "styles-LWDTC4IZ.css"
        $spec_file4 = "click_to_pay_loader_cardfetch_small_black_150_150.gif"
        $spec_file5 = "post_logo.svg"

    condition:
        // look for the ZIP header
        uint32(0) == 0x04034b50 and
        // make sure we have a local file header
        $zip_file and
        // check for file
        all of ($spec_file*) and
        all of ($spec_dir*)
}
