from albireo.core.html import analyze_html
from albireo.limits import DEFAULT_LIMITS, Limits


def test_hidden_text_and_visible_text():
    found = analyze_html(
        '<p>Hello</p><div style="DISPLAY : none">secret filler text for filters</div>'
        '<span style="font-size:0px">another hidden sentence here</span>'
        "<div hidden><p>nested hidden paragraph text</p></div>",
        DEFAULT_LIMITS,
    )
    assert len(found.hidden_texts) == 3
    assert found.visible_text == "Hello"


def test_short_hidden_text_is_ignored():
    found = analyze_html('<span style="display:none">preview</span>', DEFAULT_LIMITS)
    assert found.hidden_texts == []


def test_tracking_pixel_and_normal_image():
    found = analyze_html(
        '<img src="https://t.example/p.gif" width="1" height="1">'
        '<img src="https://t.example/q.gif" style="width:0px;height:0px">'
        '<img src="https://cdn.example/logo.png" width="200">'
        '<img src="cid:logo@x">',
        DEFAULT_LIMITS,
    )
    assert found.tracking_pixels == ["https://t.example/p.gif", "https://t.example/q.gif"]
    assert found.remote_images == 3


def test_forms_links_and_refresh():
    found = analyze_html(
        '<form action="https://c.example/p" method="POST"><input type="PASSWORD" name="pw">'
        '</form><a href="https://a.example"><img alt="Logo"></a>'
        '<meta http-equiv="Refresh" content="0; URL=\'https://r.example/\'">'
        '<base href="https://b.example/"><script></script><iframe src="https://f.example"></iframe>',
        DEFAULT_LIMITS,
    )
    assert found.forms[0]["has_password"] and found.forms[0]["method"] == "post"
    assert [(link.source, link.url) for link in found.links] == [
        ("html:form", "https://c.example/p"),
        ("html:a", "https://a.example"),
        ("html:meta-refresh", "https://r.example/"),
        ("html:iframe", "https://f.example"),
    ]
    assert found.links[1].text == "[image: Logo]"
    assert found.base_href == "https://b.example/"
    assert (found.scripts, found.iframes) == (1, 1)


def test_deep_nesting_and_element_cap():
    deep = "<div>" * 20000 + "x" + "</div>" * 20000
    assert analyze_html(deep, DEFAULT_LIMITS).visible_text == "x"
    capped = analyze_html("<p>a</p>" * 100, Limits(max_html_elements=10))
    assert capped.elements_capped
