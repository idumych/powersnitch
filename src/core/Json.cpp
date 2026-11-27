#include "Json.h"

#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace ps {

namespace {

class Reader {
public:
	Reader(const std::string& text) : fText(text) {}

	Json Document()
	{
		Json value = Value(0);
		Skip();
		if (fPos != fText.size())
			Fail("trailing text");
		return value;
	}

private:
	[[noreturn]] void Fail(const char* what)
	{
		throw JsonError(std::string("JSON: ") + what + " at offset "
			+ std::to_string(fPos));
	}

	void Skip()
	{
		while (fPos < fText.size()) {
			char c = fText[fPos];
			if (c == ' ' || c == '\t' || c == '\n' || c == '\r')
				fPos++;
			else if (c == '/' && fPos + 1 < fText.size() && fText[fPos + 1] == '/') {
				while (fPos < fText.size() && fText[fPos] != '\n')
					fPos++;
			} else if (c == '/' && fPos + 1 < fText.size()
				&& fText[fPos + 1] == '*') {
				size_t end = fText.find("*/", fPos + 2);
				if (end == std::string::npos)
					Fail("unterminated comment");
				fPos = end + 2;
			} else
				break;
		}
	}

	bool Literal(const char* word)
	{
		size_t n = strlen(word);
		if (fText.compare(fPos, n, word) != 0)
			return false;
		fPos += n;
		return true;
	}

	static void AppendUtf8(std::string& out, unsigned code)
	{
		if (code < 0x80)
			out += (char)code;
		else if (code < 0x800) {
			out += (char)(0xC0 | code >> 6);
			out += (char)(0x80 | (code & 0x3F));
		} else if (code < 0x10000) {
			out += (char)(0xE0 | code >> 12);
			out += (char)(0x80 | ((code >> 6) & 0x3F));
			out += (char)(0x80 | (code & 0x3F));
		} else {
			out += (char)(0xF0 | code >> 18);
			out += (char)(0x80 | ((code >> 12) & 0x3F));
			out += (char)(0x80 | ((code >> 6) & 0x3F));
			out += (char)(0x80 | (code & 0x3F));
		}
	}

	unsigned Hex4()
	{
		if (fPos + 4 > fText.size())
			Fail("bad escape");
		unsigned value = 0;
		for (int i = 0; i < 4; i++) {
			char c = fText[fPos++];
			value <<= 4;
			if (c >= '0' && c <= '9') value |= c - '0';
			else if (c >= 'a' && c <= 'f') value |= c - 'a' + 10;
			else if (c >= 'A' && c <= 'F') value |= c - 'A' + 10;
			else Fail("bad escape");
		}
		return value;
	}

	std::string StringValue()
	{
		fPos++;	// opening quote
		std::string out;
		while (true) {
			if (fPos >= fText.size())
				Fail("unterminated string");
			char c = fText[fPos++];
			if (c == '"')
				return out;
			if (c != '\\') {
				out += c;
				continue;
			}
			if (fPos >= fText.size())
				Fail("bad escape");
			char e = fText[fPos++];
			switch (e) {
				case '"': out += '"'; break;
				case '\\': out += '\\'; break;
				case '/': out += '/'; break;
				case 'b': out += '\b'; break;
				case 'f': out += '\f'; break;
				case 'n': out += '\n'; break;
				case 'r': out += '\r'; break;
				case 't': out += '\t'; break;
				case 'u':
				{
					unsigned code = Hex4();
					if (code >= 0xD800 && code < 0xDC00
						&& fText.compare(fPos, 2, "\\u") == 0) {
						fPos += 2;
						unsigned low = Hex4();
						code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
					}
					AppendUtf8(out, code);
					break;
				}
				default:
					Fail("bad escape");
			}
		}
	}

	Json Value(int depth)
	{
		if (depth > 64)
			Fail("nested too deeply");
		Skip();
		if (fPos >= fText.size())
			Fail("unexpected end");
		char c = fText[fPos];
		if (c == '{') {
			fPos++;
			Json object = Json::MakeObject();
			while (true) {
				Skip();
				if (fPos < fText.size() && fText[fPos] == '}') {
					fPos++;
					return object;
				}
				if (fPos >= fText.size() || fText[fPos] != '"')
					Fail("expected a key");
				std::string key = StringValue();
				Skip();
				if (fPos >= fText.size() || fText[fPos] != ':')
					Fail("expected ':'");
				fPos++;
				object.Add(std::move(key), Value(depth + 1));
				Skip();
				if (fPos < fText.size() && fText[fPos] == ',')
					fPos++;
				else if (fPos < fText.size() && fText[fPos] == '}')
					continue;
				else
					Fail("expected ',' or '}'");
			}
		}
		if (c == '[') {
			fPos++;
			Json array = Json::MakeArray();
			while (true) {
				Skip();
				if (fPos < fText.size() && fText[fPos] == ']') {
					fPos++;
					return array;
				}
				array.Append(Value(depth + 1));
				Skip();
				if (fPos < fText.size() && fText[fPos] == ',')
					fPos++;
				else if (fPos < fText.size() && fText[fPos] == ']')
					continue;
				else
					Fail("expected ',' or ']'");
			}
		}
		if (c == '"')
			return Json(StringValue());
		if (Literal("true"))
			return Json(true);
		if (Literal("false"))
			return Json(false);
		if (Literal("null"))
			return Json();
		if (c == '-' || (c >= '0' && c <= '9')) {
			const char* start = fText.c_str() + fPos;
			char* end;
			double value = strtod(start, &end);
			if (end == start)
				Fail("bad number");
			fPos += end - start;
			return Json(value);
		}
		Fail("unexpected character");
	}

	const std::string& fText;
	size_t fPos = 0;
};


void
write_string(std::string& out, const std::string& s)
{
	out += '"';
	for (unsigned char c : s) {
		switch (c) {
			case '"': out += "\\\""; break;
			case '\\': out += "\\\\"; break;
			case '\n': out += "\\n"; break;
			case '\r': out += "\\r"; break;
			case '\t': out += "\\t"; break;
			default:
				if (c < 0x20) {
					char buffer[8];
					snprintf(buffer, sizeof(buffer), "\\u%04x", c);
					out += buffer;
				} else
					out += (char)c;	// UTF-8 stays as it is
		}
	}
	out += '"';
}

}	// namespace


std::string
Json::AsText() const
{
	switch (fType) {
		case String: return fString;
		case Bool: return fBool ? "true" : "false";
		case Number:
		{
			if (std::floor(fNumber) == fNumber && std::fabs(fNumber) < 1e15)
				return std::to_string((long long)fNumber);
			char buffer[32];
			snprintf(buffer, sizeof(buffer), "%.17g", fNumber);
			return buffer;
		}
		default: return "";
	}
}


const Json&
Json::operator[](const std::string& key) const
{
	static const Json kNull;
	for (const auto& member : fMembers) {
		if (member.first == key)
			return member.second;
	}
	return kNull;
}


void
Json::Set(const std::string& key, Json value)
{
	fType = Object;
	for (auto& member : fMembers) {
		if (member.first == key) {
			member.second = std::move(value);
			return;
		}
	}
	fMembers.emplace_back(key, std::move(value));
}


std::vector<std::string>
Json::Strings() const
{
	std::vector<std::string> list;
	if (fType == String)
		list.push_back(fString);
	else if (fType == Array) {
		for (const Json& item : fItems) {
			if (item.IsString())
				list.push_back(item.fString);
		}
	}
	return list;
}


Json
Json::Parse(const std::string& text)
{
	Reader reader(text);
	return reader.Document();
}


std::string
Json::Write(int indent) const
{
	std::string out;
	_Write(out, indent, 0);
	return out;
}


void
Json::_Write(std::string& out, int indent, int depth) const
{
	auto newline = [&](int level) {
		if (indent > 0) {
			out += '\n';
			out.append(level * indent, ' ');
		}
	};
	switch (fType) {
		case Null: out += "null"; break;
		case Bool:
		case Number: out += AsText(); break;
		case String: write_string(out, fString); break;
		case Array:
			if (fItems.empty()) {
				out += "[]";
				break;
			}
			out += '[';
			for (size_t i = 0; i < fItems.size(); i++) {
				if (i > 0)
					out += ',';
				newline(depth + 1);
				fItems[i]._Write(out, indent, depth + 1);
			}
			newline(depth);
			out += ']';
			break;
		case Object:
			if (fMembers.empty()) {
				out += "{}";
				break;
			}
			out += '{';
			for (size_t i = 0; i < fMembers.size(); i++) {
				if (i > 0)
					out += ',';
				newline(depth + 1);
				write_string(out, fMembers[i].first);
				out += indent > 0 ? ": " : ":";
				fMembers[i].second._Write(out, indent, depth + 1);
			}
			newline(depth);
			out += '}';
			break;
	}
}

}	// namespace ps
