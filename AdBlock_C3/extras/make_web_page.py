#!/usr/bin/env python3
"""Regenerates ../web_page.h from dashboard.html (gzip-compressed byte array).
Run this after editing dashboard.html:  python3 make_web_page.py"""
import gzip, os
here = os.path.dirname(os.path.abspath(__file__))
html = open(os.path.join(here, 'dashboard.html'), 'rb').read()
gz = gzip.compress(html, compresslevel=9, mtime=0)
rows = [', '.join('0x%02x' % b for b in gz[i:i + 20]) for i in range(0, len(gz), 20)]
out = ('// web_page.h - GENERATED from extras/dashboard.html by extras/make_web_page.py. Do not edit by hand.\n'
       '// %d bytes of HTML, gzip-compressed to %d bytes.\n#pragma once\n#include <pgmspace.h>\n'
       'static const size_t PAGE_GZ_LEN = %d;\nstatic const uint8_t PAGE_GZ[] PROGMEM = {\n  %s\n};\n'
       % (len(html), len(gz), len(gz), ',\n  '.join(rows)))
open(os.path.join(here, '..', 'web_page.h'), 'w').write(out)
print('web_page.h: %d -> %d bytes' % (len(html), len(gz)))
