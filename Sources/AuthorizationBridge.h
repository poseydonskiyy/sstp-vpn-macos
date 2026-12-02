#include <Security/Authorization.h>
#include <stdio.h>
#include <stdbool.h>

OSStatus SSTPStartAuthorized(AuthorizationRef authorization, const char *executable, bool maintenance, FILE **channel);
