// Counted texts with their plural forms (ICU syntax, through the catalog):
//   plural(B_TRANSLATE("{0, plural, one{# program} other{# programs}}"), n)
#pragma once

#include <String.h>
#include <StringFormat.h>


inline BString
plural(const char* pattern, int64 count)
{
	BString text;
	if (BStringFormat(pattern).Format(text, count) != B_OK)
		text.SetToFormat("%" B_PRId64, count);
	return text;
}
