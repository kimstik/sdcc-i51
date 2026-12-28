#define JSMN_HEADER
#include "jsmn.h"

static const char text[] = "{\"n\":[12,true],\"k\":\"x\\ny\"}";
static jsmntok_t tokens[7];
static jsmn_parser parser;

int check(void)
{
    jsmn_init(&parser);
    if (jsmn_parse(&parser, text, sizeof(text) - 1, tokens, 2) != JSMN_ERROR_NOMEM)
        return 0;
    if (jsmn_parse(&parser, text, sizeof(text) - 1, tokens, 7) != 7)
        return 0;
    if (tokens[0].type != JSMN_OBJECT || tokens[0].size != 2 || tokens[2].type != JSMN_ARRAY || tokens[2].size != 2 ||
        tokens[4].type != JSMN_PRIMITIVE || tokens[4].end - tokens[4].start != 4 || tokens[6].type != JSMN_STRING)
        return 0;
    jsmn_init(&parser);
    return jsmn_parse(&parser, "[1,", 3, tokens, 7) == JSMN_ERROR_PART;
}
