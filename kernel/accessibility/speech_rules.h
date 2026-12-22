#pragma once

#include "util/types.h"

/*
 * DuetOS - English pronunciation tables for speech_text.cpp (the only file
 * that includes this one).
 *
 * Phonemes are written as ARPAbet names separated by spaces; a trailing 1
 * marks the stressed vowel. Without one, speech_text.cpp picks the vowel.
 */

namespace duetos::accessibility::speech::detail
{

struct SpeechWord
{
    const char* word;
    const char* phonemes; // "=" means: spell it
};

// Words the rules get wrong, unstressed function words, and the words the
// desktop says most. Regular plurals and -ed / -ing forms are derived.
// clang-format off
inline constexpr SpeechWord kSpeechWords[] = {
    // Function words.
    {"a", "AX"}, {"about", "AX B AW1 T"}, {"again", "AX G EH1 N"}, {"all", "AO1 L"}, {"an", "AX N"},
    {"and", "AX N D"}, {"any", "EH1 N IY"}, {"are", "AA R"}, {"as", "AX Z"}, {"at", "AX T"},
    {"been", "B IH N"}, {"both", "B OW1 TH"}, {"but", "B AX T"}, {"by", "B AY"}, {"can", "K AE N"},
    {"could", "K UH D"}, {"do", "D UW"}, {"does", "D AH Z"}, {"done", "D AH1 N"}, {"for", "F AO R"},
    {"from", "F R AX M"}, {"give", "G IH1 V"}, {"gone", "G AO1 N"}, {"has", "HH AE Z"}, {"have", "HH AE V"},
    {"he", "HH IY"}, {"her", "HH ER"}, {"his", "HH IH Z"}, {"i", "AY"}, {"if", "IH F"}, {"in", "IH N"},
    {"into", "IH1 N T UW"}, {"is", "IH Z"}, {"it", "IH T"}, {"its", "IH T S"}, {"live", "L IH1 V"},
    {"many", "M EH1 N IY"}, {"me", "M IY"}, {"my", "M AY"}, {"no", "N OW1"}, {"not", "N AA1 T"},
    {"of", "AX V"}, {"off", "AO1 F"}, {"on", "AA1 N"}, {"once", "W AH1 N S"}, {"one", "W AH1 N"},
    {"only", "OW1 N L IY"}, {"or", "AO R"}, {"other", "AH1 DH ER"}, {"our", "AW ER"}, {"put", "P UH1 T"},
    {"said", "S EH D"}, {"she", "SH IY"}, {"should", "SH UH D"}, {"so", "S OW"}, {"some", "S AH M"},
    {"than", "DH AE N"}, {"that", "DH AE T"}, {"the", "DH AX"}, {"their", "DH EH R"}, {"them", "DH EH M"},
    {"then", "DH EH1 N"}, {"there", "DH EH R"}, {"these", "DH IY Z"}, {"they", "DH EY"}, {"this", "DH IH S"},
    {"those", "DH OW Z"}, {"to", "T UW"}, {"too", "T UW1"}, {"two", "T UW1"}, {"us", "AH S"},
    {"very", "V EH1 R IY"}, {"was", "W AX Z"}, {"we", "W IY"}, {"were", "W ER"}, {"what", "W AH1 T"},
    {"when", "W EH N"}, {"where", "W EH1 R"}, {"who", "HH UW1"}, {"will", "W IH L"}, {"with", "W IH DH"},
    {"would", "W UH D"}, {"yes", "Y EH1 S"}, {"you", "Y UW"}, {"your", "Y AO R"},

    // The desktop's vocabulary.
    {"accent", "AE1 K S EH N T"}, {"access", "AE1 K S EH S"}, {"account", "AX K AW1 N T"},
    {"adapter", "AX D AE1 P T ER"}, {"address", "AE1 D R EH S"}, {"alert", "AX L ER1 T"},
    {"allow", "AX L AW1"}, {"announcement", "AX N AW1 N S M AX N T"}, {"app", "AE1 P"},
    {"application", "AE P L IH K EY1 SH AX N"}, {"apply", "AX P L AY1"}, {"archive", "AA1 R K AY V"}, {"audio", "AO1 D IY OW"},
    {"automatic", "AO T AX M AE1 T IH K"}, {"available", "AX V EY1 L AX B AX L"}, {"base", "B EY1 S"},
    {"battery", "B AE1 T ER IY"}, {"bluetooth", "B L UW1 T UW TH"}, {"bookmark", "B UH1 K M AA R K"},
    {"browse", "B R AW1 Z"}, {"browser", "B R AW1 Z ER"}, {"build", "B IH1 L D"}, {"busy", "B IH1 Z IY"},
    {"button", "B AH1 T AX N"}, {"calculator", "K AE1 L K Y AX L EY T ER"}, {"calendar", "K AE1 L AX N D ER"},
    {"camera", "K AE1 M R AX"}, {"cancel", "K AE1 N S AX L"}, {"candidate", "K AE1 N D IH D EY T"},
    {"capture", "K AE1 P CH ER"}, {"case", "K EY1 S"}, {"character", "K AE1 R IH K T ER"},
    {"checkbox", "CH EH1 K B AA K S"}, {"checked", "CH EH1 K T"}, {"clear", "K L IH1 R"},
    {"clipboard", "K L IH1 P B AO R D"}, {"clock", "K L AA1 K"}, {"close", "K L OW1 Z"},
    {"collapsed", "K AX L AE1 P S T"}, {"color", "K AH1 L ER"}, {"colour", "K AH1 L ER"},
    {"committed", "K AX M IH1 T IH D"}, {"computer", "K AX M P Y UW1 T ER"}, {"console", "K AA1 N S OW L"},
    {"content", "K AA1 N T EH N T"}, {"control", "K AX N T R OW1 L"}, {"copy", "K AA1 P IY"},
    {"custom", "K AH1 S T AX M"}, {"data", "D EY1 T AX"}, {"database", "D EY1 T AX B EY S"},
    {"default", "D IH F AO1 L T"}, {"delete", "D IH L IY1 T"}, {"desktop", "D EH1 S K T AA P"},
    {"device", "D IH V AY1 S"}, {"dialog", "D AY1 AX L AA G"}, {"digital", "D IH1 JH IH T AX L"},
    {"direct", "D ER EH1 K T"}, {"directory", "D ER EH1 K T ER IY"}, {"disabled", "D IH S EY1 B AX L D"},
    {"disconnected", "D IH S K AX N EH1 K T IH D"}, {"display", "D IH S P L EY1"},
    {"divide", "D IH V AY1 D"}, {"document", "D AA1 K Y AX M AX N T"}, {"downloads", "D AW1 N L OW D Z"},
    {"download", "D AW1 N L OW D"}, {"duetos", "D UW EH1 T OW EH S"}, {"duet", "D UW EH1 T"},
    {"edit", "EH1 D IH T"}, {"empty", "EH1 M P T IY"}, {"enable", "IH N EY1 B AX L"},
    {"enabled", "IH N EY1 B AX L D"}, {"engine", "EH1 N JH IH N"}, {"english", "IH1 NG G L IH SH"},
    {"enter", "EH1 N T ER"}, {"ethernet", "IY1 TH ER N EH T"}, {"expanded", "IH K S P AE1 N D IH D"},
    {"expand", "IH K S P AE1 N D"}, {"explorer", "IH K S P L AO1 R ER"}, {"failed", "F EY1 L D"},
    {"false", "F AO1 L S"}, {"favorite", "F EY1 V R IH T"}, {"favorites", "F EY1 V R IH T S"},
    {"find", "F AY1 N D"}, {"folder", "F OW1 L D ER"}, {"friday", "F R AY1 D EY"},
    {"general", "JH EH1 N R AX L"}, {"get", "G EH1 T"}, {"graphics", "G R AE1 F IH K S"},
    {"hard", "HH AA1 R D"}, {"hello", "HH AX L OW1"}, {"hidden", "HH IH1 D AX N"},
    {"history", "HH IH1 S T ER IY"}, {"house", "HH AW1 S"}, {"how", "HH AW1"}, {"icon", "AY1 K AA N"},
    {"image", "IH1 M IH JH"}, {"input", "IH1 N P UH T"}, {"internet", "IH1 N T ER N EH T"},
    {"invalid", "IH N V AE1 L IH D"}, {"kernel", "K ER1 N AX L"}, {"keyboard", "K IY1 B AO R D"},
    {"language", "L AE1 NG G W IH JH"}, {"layout", "L EY1 AW T"}, {"level", "L EH1 V AX L"},
    {"license", "L AY1 S AX N S"}, {"list", "L IH1 S T"}, {"load", "L OW1 D"}, {"locale", "L OW K AE1 L"},
    {"location", "L OW K EY1 SH AX N"}, {"lost", "L AO1 S T"}, {"machine", "M AX SH IY1 N"},
    {"magnifier", "M AE1 G N IH F AY ER"}, {"manager", "M AE1 N IH JH ER"}, {"menu", "M EH1 N Y UW"},
    {"microphone", "M AY1 K R AX F OW N"}, {"minimize", "M IH1 N IH M AY Z"}, {"minute", "M IH1 N IH T"},
    {"mobile", "M OW1 B AX L"}, {"monday", "M AH1 N D EY"}, {"monitor", "M AA1 N IH T ER"},
    {"mouse", "M AW1 S"}, {"move", "M UW1 V"}, {"music", "M Y UW1 Z IH K"},
    {"narrator", "N AE1 R EY T ER"}, {"native", "N EY1 T IH V"}, {"network", "N EH1 T W ER K"},
    {"new", "N UW1"}, {"notepad", "N OW1 T P AE D"}, {"now", "N AW1"}, {"number", "N AH1 M B ER"},
    {"offline", "AO F L AY1 N"}, {"ok", "OW K EY1"}, {"okay", "OW K EY1"}, {"online", "AA N L AY1 N"},
    {"open", "OW1 P AX N"}, {"opened", "OW1 P AX N D"}, {"option", "AA1 P SH AX N"},
    {"output", "AW1 T P UH T"}, {"password", "P AE1 S W ER D"}, {"people", "P IY1 P AX L"},
    {"percent", "P ER S EH1 N T"}, {"picture", "P IH1 K CH ER"}, {"preedit", "P R IY EH1 D IH T"},
    {"privacy", "P R AY1 V AX S IY"}, {"process", "P R AA1 S EH S"}, {"product", "P R AA1 D AX K T"},
    {"profile", "P R OW1 F AY L"}, {"progress", "P R AA1 G R EH S"}, {"project", "P R AA1 JH EH K T"},
    {"purchase", "P ER1 CH AX S"}, {"quiet", "K W AY1 AX T"}, {"read", "R IY1 D"}, {"reader", "R IY1 D ER"},
    {"readme", "R IY1 D M IY"}, {"recent", "R IY1 S AX N T"}, {"record", "R EH1 K ER D"},
    {"release", "R IH L IY1 S"}, {"restart", "R IY S T AA1 R T"}, {"restore", "R IH S T AO1 R"},
    {"result", "R IH Z AH1 L T"}, {"saturday", "S AE1 T ER D EY"}, {"saved", "S EY1 V D"},
    {"screen", "S K R IY1 N"}, {"screenshot", "S K R IY1 N SH AA T"}, {"scroll", "S K R OW1 L"},
    {"second", "S EH1 K AX N D"}, {"select", "S AX L EH1 K T"}, {"selected", "S AX L EH1 K T IH D"},
    {"server", "S ER1 V ER"}, {"settings", "S EH1 T IH NG Z"}, {"seven", "S EH1 V AX N"},
    {"shadow", "SH AE1 D OW"}, {"sleep", "S L IY1 P"}, {"speaker", "S P IY1 K ER"},
    {"speech", "S P IY1 CH"}, {"sunday", "S AH1 N D EY"}, {"sure", "SH UH1 R"}, {"system", "S IH1 S T AX M"},
    {"taskbar", "T AE1 S K B AA R"}, {"terminal", "T ER1 M IH N AX L"}, {"text", "T EH1 K S T"},
    {"theme", "TH IY1 M"}, {"three", "TH R IY1"}, {"thursday", "TH ER1 Z D EY"}, {"today", "T AX D EY1"},
    {"touch", "T AH1 CH"}, {"trash", "T R AE1 SH"}, {"tuesday", "T UW1 Z D EY"},
    {"unavailable", "AH N AX V EY1 L AX B AX L"}, {"unchecked", "AH N CH EH1 K T"},
    {"unknown", "AH N N OW1 N"}, {"unreadable", "AH N R IY1 D AX B AX L"}, {"untitled", "AH N T AY1 T AX L D"},
    {"update", "AH1 P D EY T"}, {"user", "Y UW1 Z ER"}, {"view", "V Y UW1"}, {"video", "V IH1 D IY OW"},
    {"volume", "V AA1 L Y UW M"}, {"wallpaper", "W AO1 L P EY P ER"}, {"warning", "W AO1 R N IH NG"},
    {"wednesday", "W EH1 N Z D EY"}, {"welcome", "W EH1 L K AX M"}, {"wifi", "W AY1 F AY"},
    {"window", "W IH1 N D OW"}, {"windows", "W IH1 N D OW Z"}, {"wireless", "W AY1 R L AX S"},
    {"word", "W ER1 D"}, {"world", "W ER1 L D"}, {"wrong", "R AO1 NG"}, {"year", "Y IH1 R"},

    // Numbers and the names of symbols.
    {"colon", "K OW1 L AX N"}, {"comma", "K AA1 M AX"}, {"dollar", "D AA1 L ER"}, {"dont", "D OW1 N T"},
    {"eleven", "IH L EH1 V AX N"}, {"equals", "IY1 K W AX L Z"}, {"euro", "Y UH1 R OW"},
    {"hundred", "HH AH1 N D R IH D"}, {"million", "M IH1 L Y AX N"}, {"minus", "M AY1 N AX S"},
    {"paren", "P EH R EH1 N"}, {"semicolon", "S EH1 M IY K OW L AX N"}, {"thousand", "TH AW1 Z AX N D"},
    {"tilde", "T IH1 L D AX"}, {"underscore", "AH1 N D ER S K AO R"}, {"zero", "Z IH1 R OW"},

    // Short words that also turn up in capitals; other short capital words
    // are spelled.
    {"add", "AE1 D"}, {"bin", "B IH1 N"}, {"cut", "K AH1 T"}, {"day", "D EY1"}, {"end", "EH1 N D"},
    {"fat", "F AE1 T"}, {"key", "K IY1"}, {"log", "L AO1 G"}, {"map", "M AE1 P"}, {"mac", "M AE1 K"}, {"net", "N EH1 T"},
    {"old", "OW1 L D"}, {"out", "AW1 T"}, {"ram", "R AE1 M"}, {"run", "R AH1 N"}, {"set", "S EH1 T"},
    {"tab", "T AE1 B"}, {"tmp", "T EH1 M P"}, {"top", "T AA1 P"}, {"up", "AH1 P"}, {"use", "Y UW1 Z"},
    {"way", "W EY1"}, {"zip", "Z IH1 P"},

    // Spelled although they look like words.
    {"api", "="}, {"bios", "B AY1 OW S"}, {"cpu", "="}, {"exe", "="}, {"gpu", "="}, {"gui", "="},
    {"html", "="}, {"http", "="}, {"https", "="}, {"id", "="}, {"io", "="}, {"ip", "="}, {"iso", "="},
    {"jpeg", "JH EY1 P EH G"}, {"osk", "="}, {"ui", "="}, {"uefi", "="}, {"url", "="}, {"usb", "="},
};
// clang-format on

struct SpeechRule
{
    const char* left;
    const char* match;
    const char* right;
    const char* phonemes;
};

// Letter-to-sound rules. The first rule that fits at a position wins, so the
// special cases stand before the general one of their letter; the last rule of
// each letter has no context. `left` is matched from the position backwards,
// `right` forwards. Lower-case letters stand for themselves, and
//   _  word boundary                 V  a vowel letter (a e i o u y)
//   C  a consonant letter            Z  any number of consonant letters
//   F  e, i or y                     K  a voiceless letter (c f k p s t x)
//   S  a silent-e style ending: e es ed er ers ing able, then the boundary
//   M  the same without er and ing: e es ed, then the boundary
// clang-format off
inline constexpr SpeechRule kSpeechRules[] = {
    {"_", "a", "_", "AX"}, {"_", "around", "", "AX R AW1 N D"}, {"w", "ar", "", "AO R"},
    {"", "arr", "", "AE R"}, {"_Z", "are", "_", "EH R"}, {"", "ar", "M", "EH R"}, {"", "ar", "", "AA R"},
    {"", "air", "", "EH R"}, {"_Z", "able", "_", "EY B AX L"}, {"", "able", "_", "AX B AX L"},
    {"", "ally", "_", "AX L IY"}, {"VZ", "al", "_", "AX L"}, {"", "al", "k", "AO"}, {"", "al", "l", "AO"},
    {"VZ", "age", "_", "IH JH"}, {"VZ", "ages", "_", "IH JH IH Z"}, {"", "ation", "", "EY1 SH AX N"},
    {"", "ange", "", "EY N JH"}, {"", "a", "ste", "EY"}, {"", "augh", "", "AO"}, {"", "au", "", "AO"},
    {"", "aw", "", "AO"}, {"", "ay", "", "EY"}, {"", "ai", "", "EY"}, {"", "a", "tor", "EY"},
    {"", "a", "ting", "EY"}, {"", "a", "CS", "EY"}, {"", "a", "Cle_", "EY"}, {"qu", "a", "", "AA"},
    {"w", "a", "", "AA"}, {"", "a", "_", "AX"}, {"", "a", "", "AE"},

    {"", "bb", "", "B"}, {"m", "b", "_", ""}, {"", "b", "", "B"},

    {"_", "ch", "r", "K"}, {"s", "ch", "", "K"}, {"", "ch", "", "CH"}, {"", "ck", "", "K"},
    {"", "cc", "F", "K S"}, {"", "cc", "", "K"}, {"", "cia", "", "SH AX"}, {"", "cio", "", "SH AX"},
    {"", "cie", "n", "SH AX"}, {"s", "c", "F", ""}, {"", "c", "F", "S"}, {"", "c", "", "K"},

    {"", "dd", "", "D"}, {"", "dge", "_", "JH"}, {"", "dg", "F", "JH"}, {"", "d", "", "D"},

    {"_Z", "e", "_", "IY"}, {"_Z", "ed", "_", "EH D"}, {"t", "ed", "_", "IH D"}, {"d", "ed", "_", "IH D"},
    {"K", "ed", "_", "T"}, {"sh", "ed", "_", "T"}, {"ch", "ed", "_", "T"}, {"", "ed", "_", "D"},
    {"_Z", "es", "_", "EH S"}, {"s", "es", "_", "IH Z"}, {"z", "es", "_", "IH Z"}, {"x", "es", "_", "IH Z"},
    {"c", "es", "_", "IH Z"}, {"g", "es", "_", "IH Z"}, {"h", "es", "_", "IH Z"}, {"K", "es", "_", "S"},
    {"", "es", "_", "Z"}, {"", "e", "_", ""}, {"VC", "e", "ly_", ""}, {"VC", "e", "ment", ""},
    {"VC", "e", "ful", ""}, {"VC", "e", "less", ""}, {"", "ear", "ch", "ER"}, {"", "ear", "n", "ER"},
    {"", "ear", "l", "ER"}, {"", "ear", "", "IH R"}, {"", "ead", "", "EH D"}, {"", "eather", "", "EH DH ER"},
    {"", "ea", "", "IY"}, {"", "eer", "", "IH R"}, {"", "ee", "", "IY"}, {"", "eigh", "", "EY"},
    {"", "ei", "", "IY"}, {"", "ey", "_", "IY"}, {"", "ey", "", "EY"}, {"", "eu", "", "Y UW"},
    {"_f", "ew", "", "Y UW"}, {"", "ew", "", "UW"}, {"", "eo", "", "IY AX"}, {"", "eri", "V", "IH R IY"},
    {"_Z", "er", "e_", "IH R"}, {"", "er", "V", "ER"}, {"", "er", "", "ER"}, {"", "e", "CM", "IY"},
    {"VZ", "en", "_", "AX N"}, {"VZ", "el", "_", "AX L"}, {"VZ", "em", "_", "AX M"},
    {"VZ", "ent", "", "AX N T"}, {"VZ", "ence", "_", "AX N S"}, {"VZ", "et", "_", "IH T"},
    {"VZ", "e", "ts_", "IH"}, {"_", "ex", "V", "IH G Z"}, {"_", "e", "v", "IH"}, {"_r", "e", "CV", "IY"},
    {"_d", "e", "CV", "IH"}, {"_b", "e", "CV", "IH"}, {"_pr", "e", "CV", "IY"}, {"", "e", "", "EH"},

    {"", "ff", "", "F"}, {"", "f", "", "F"},

    {"_", "gn", "", "N"}, {"", "gg", "", "G"}, {"", "ght", "", "T"}, {"", "gh", "_", ""}, {"", "gh", "", "G"},
    {"be", "g", "in", "G"}, {"_", "g", "i", "G"}, {"", "gu", "F", "G"}, {"", "g", "F", "JH"}, {"", "g", "", "G"},

    {"_", "hour", "", "AW ER"}, {"", "h", "V", "HH"}, {"", "h", "", ""},

    {"", "igh", "", "AY"}, {"", "ign", "_", "AY N"}, {"_Z", "ie", "_", "AY"}, {"_Z", "ied", "_", "AY D"},
    {"_Z", "ies", "_", "AY Z"}, {"", "ied", "_", "IY D"}, {"", "ies", "_", "IY Z"}, {"", "ier", "_", "IY ER"},
    {"", "ing", "", "IH NG"}, {"", "ion", "", "Y AX N"}, {"", "ie", "", "IY"}, {"", "ir", "M", "AY R"},
    {"", "ir", "", "ER"}, {"", "ique", "_", "IY K"}, {"", "ild", "_", "AY L D"}, {"", "ind", "_", "AY N D"},
    {"VZ", "ive", "", "IH V"}, {"VZ", "ice", "_", "IH S"}, {"VZ", "ile", "_", "AX L"},
    {"VZ", "ine", "_", "IH N"}, {"VZ", "i", "ted_", "IH"}, {"VZ", "i", "ting_", "IH"}, {"VZ", "i", "ter_", "IH"},
    {"", "i", "CS", "AY"}, {"_Z", "ia", "", "AY AX"}, {"", "ia", "", "IY AX"}, {"", "io", "", "IY OW"},
    {"", "i", "_", "IY"}, {"", "i", "tle_", "AY"}, {"", "i", "", "IH"},

    {"", "j", "", "JH"}, {"_", "kn", "", "N"}, {"", "k", "", "K"},

    {"C", "le", "_", "AX L"}, {"C", "les", "_", "AX L Z"}, {"C", "led", "_", "AX L D"},
    {"", "ll", "", "L"}, {"", "l", "", "L"},

    {"", "mm", "", "M"}, {"", "m", "", "M"},

    {"", "nn", "", "N"}, {"m", "n", "_", ""}, {"", "ng", "l", "NG G"}, {"", "ng", "r", "NG G"},
    {"", "nging", "_", "NG IH NG"}, {"", "ng", "F", "N JH"}, {"", "ng", "", "NG"}, {"", "n", "k", "NG"},
    {"", "n", "", "N"},

    {"", "oa", "", "OW"}, {"", "oi", "", "OY"}, {"", "oy", "", "OY"}, {"", "ook", "", "UH K"},
    {"", "oor", "", "AO R"}, {"g", "oo", "d", "UH"}, {"", "oo", "", "UW"}, {"", "ough", "t", "AO"},
    {"", "ough", "", "OW"}, {"", "our", "", "AO R"}, {"", "ous", "", "AX S"}, {"gr", "ou", "", "UW"},
    {"", "ou", "", "AW"}, {"d", "ow", "n", "AW"}, {"t", "ow", "n", "AW"}, {"", "ow", "er", "AW"},
    {"", "ow", "", "OW"}, {"VZ", "or", "_", "ER"}, {"VZ", "or", "s_", "ER"}, {"w", "or", "", "ER"},
    {"", "orr", "", "AO R"}, {"", "or", "", "AO R"}, {"", "o", "ld", "OW"}, {"", "o", "ll_", "OW"},
    {"r", "o", "ll", "OW"}, {"", "o", "st_", "OW"}, {"", "oe", "", "OW"}, {"", "o", "_", "OW"},
    {"", "o", "CS", "OW"}, {"", "o", "tion", "OW"}, {"VZ", "on", "_", "AX N"}, {"VZ", "om", "_", "AX M"},
    {"_c", "o", "mp", "AX"}, {"_c", "o", "mm", "AX"}, {"_c", "o", "n", "AX"}, {"_pr", "o", "CV", "OW"},
    {"_pr", "o", "t", "AX"}, {"", "o", "", "AA"},

    {"", "ph", "", "F"}, {"", "pp", "", "P"}, {"_", "ps", "", "S"}, {"", "p", "", "P"},

    {"", "que", "_", "K"}, {"", "qu", "", "K W"}, {"", "q", "", "K"},

    {"", "rr", "", "R"}, {"", "rh", "", "R"}, {"", "r", "", "R"},

    {"", "sch", "", "S K"}, {"", "sh", "", "SH"}, {"", "ssion", "", "SH AX N"}, {"V", "sion", "", "ZH AX N"},
    {"", "sion", "", "SH AX N"}, {"V", "sure", "", "ZH ER"}, {"", "ss", "", "S"}, {"", "sm", "_", "Z AX M"},
    {"K", "s", "_", "S"}, {"ph", "s", "_", "S"}, {"th", "s", "_", "S"}, {"C", "s", "_", "Z"},
    {"u", "s", "_", "S"}, {"i", "s", "_", "S"}, {"a", "s", "_", "S"}, {"V", "s", "_", "Z"},
    {"_Ze", "s", "V", "S"}, {"V", "s", "V", "Z"}, {"", "s", "", "S"},

    {"", "tch", "", "CH"}, {"", "tt", "", "T"}, {"V", "th", "er", "DH"}, {"", "th", "", "TH"},
    {"s", "tion", "", "CH AX N"}, {"", "tion", "", "SH AX N"}, {"", "tia", "", "SH AX"},
    {"", "ture", "", "CH ER"}, {"", "tu", "al", "CH UW"}, {"s", "t", "en", ""}, {"", "t", "", "T"},

    {"_", "uni", "", "Y UW N IH"}, {"", "ur", "V", "Y UH R"}, {"", "ur", "", "ER"}, {"", "ui", "", "UW"},
    {"l", "ue", "_", "UW"}, {"r", "ue", "_", "UW"}, {"", "ue", "", "Y UW"}, {"", "uy", "", "AY"},
    {"l", "u", "CS", "UW"}, {"r", "u", "CS", "UW"}, {"j", "u", "CS", "UW"}, {"", "u", "CS", "Y UW"},
    {"", "u", "tion", "UW"}, {"", "u", "_", "UW"}, {"", "u", "ll", "UH"}, {"VZ", "u", "s_", "AX"},
    {"VZ", "u", "m_", "AX"}, {"VZ", "u", "CV", "Y UW"}, {"_Z", "u", "CV", "UW"}, {"", "u", "", "AH"},

    {"", "v", "", "V"},

    {"_", "wh", "o", "HH"}, {"", "wh", "", "W"}, {"_", "wr", "", "R"}, {"", "w", "", "W"},

    {"_", "x", "", "Z"}, {"", "x", "", "K S"},

    {"_", "y", "", "Y"}, {"_Z", "y", "_", "AY"}, {"f", "y", "_", "AY"}, {"_Z", "y", "ing_", "AY"},
    {"", "y", "ing_", "IY"}, {"", "y", "CS", "AY"}, {"", "y", "_", "IY"}, {"", "y", "", "IH"},

    {"", "zz", "", "Z"}, {"", "z", "", "Z"},
};
// clang-format on

inline constexpr const char* kLetterNames[26] = {
    "EY1",
    "B IY1",
    "S IY1",
    "D IY1",
    "IY1",
    "EH1 F",
    "JH IY1",
    "EY1 CH",
    "AY1",
    "JH EY1",
    "K EY1",
    "EH1 L",
    "EH1 M",
    "EH1 N",
    "OW1",
    "P IY1",
    "K Y UW1",
    "AA1 R",
    "EH1 S",
    "T IY1",
    "Y UW1",
    "V IY1",
    "D AH1 B AX L Y UW",
    "EH1 K S",
    "W AY1",
    "Z IY1",
};

inline constexpr const char* kSmallNumbers[20] = {
    "zero", "one",    "two",    "three",    "four",     "five",    "six",     "seven",     "eight",    "nine",
    "ten",  "eleven", "twelve", "thirteen", "fourteen", "fifteen", "sixteen", "seventeen", "eighteen", "nineteen",
};

inline constexpr const char* kTens[10] = {
    "", "", "twenty", "thirty", "forty", "fifty", "sixty", "seventy", "eighty", "ninety",
};

} // namespace duetos::accessibility::speech::detail
