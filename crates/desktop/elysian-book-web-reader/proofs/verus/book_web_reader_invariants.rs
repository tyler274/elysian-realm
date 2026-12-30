use vstd::prelude::*;

verus! {

// ============================================================================
// elysian-book-web-reader: XSS-safe href scheme gate, WCAG 2.2 AA contrast &
// flag compliance, and route-base prefix invariants (DAB-1029 / DAB-1023).
// ============================================================================

pub spec const MIN_CONTRAST_RATIO_X100: u32 = 450;

pub open spec fn spec_a11y_compliant(
    keyboard_nav: bool,
    aria_live: bool,
    reduced_motion: bool,
    focus_ring: bool,
    contrast_x100: u32,
) -> bool {
    keyboard_nav && aria_live && reduced_motion && focus_ring && contrast_x100 >= MIN_CONTRAST_RATIO_X100
}

pub proof fn lemma_a11y_requires_contrast_and_all_flags(
    keyboard_nav: bool,
    aria_live: bool,
    reduced_motion: bool,
    focus_ring: bool,
    contrast_x100: u32,
)
    ensures
        contrast_x100 < MIN_CONTRAST_RATIO_X100 ==> !spec_a11y_compliant(
            keyboard_nav,
            aria_live,
            reduced_motion,
            focus_ring,
            contrast_x100,
        ),
        !keyboard_nav ==> !spec_a11y_compliant(
            keyboard_nav,
            aria_live,
            reduced_motion,
            focus_ring,
            contrast_x100,
        ),
        !reduced_motion ==> !spec_a11y_compliant(
            keyboard_nav,
            aria_live,
            reduced_motion,
            focus_ring,
            contrast_x100,
        ),
{
}

pub open spec fn spec_href_allowed(
    is_fragment: bool,
    is_single_slash_rel: bool,
    is_https: bool,
    is_http: bool,
    has_bad_char: bool,
) -> bool {
    !has_bad_char && (is_fragment || is_single_slash_rel || is_https || is_http)
}

pub proof fn lemma_dangerous_href_schemes_rejected(
    is_fragment: bool,
    is_single_slash_rel: bool,
    is_https: bool,
    is_http: bool,
)
    ensures
        !spec_href_allowed(is_fragment, is_single_slash_rel, is_https, is_http, true),
        !spec_href_allowed(false, false, false, false, false),
{
}

pub open spec fn spec_route_safe(starts_single_slash: bool, has_traversal: bool, has_bad_char: bool) -> bool {
    starts_single_slash && !has_traversal && !has_bad_char
}

pub proof fn lemma_route_rejects_traversal(starts_single_slash: bool, has_bad_char: bool)
    ensures
        !spec_route_safe(starts_single_slash, true, has_bad_char),
        !spec_route_safe(false, false, has_bad_char),
{
}

pub proof fn witness_book_web_reader_properties_reachable()
    ensures
        spec_a11y_compliant(true, true, true, true, 720),
        !spec_a11y_compliant(true, true, true, true, 449),
        spec_href_allowed(false, false, true, false, false),
        spec_route_safe(true, false, false),
{
}

fn main() {}

} // verus!
