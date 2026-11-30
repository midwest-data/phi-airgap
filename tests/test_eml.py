from phi_airgap.eml import scrub_eml


def test_header_repeated_in_another_case_does_not_crash():
    raw = (b"DKIM-Signature: a\r\nDkim-Signature: b\r\nSubject: hi\r\n"
           b"Content-Type: text/plain\r\n\r\nbody\r\n")
    out, rep = scrub_eml(raw, run_ner=False)
    assert rep.dropped_headers["dkim-signature"] == 2
    assert b"Dkim-Signature" not in out and b"DKIM-Signature" not in out
