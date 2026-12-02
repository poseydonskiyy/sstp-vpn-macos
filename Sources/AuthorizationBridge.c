#include "AuthorizationBridge.h"

OSStatus SSTPStartAuthorized(AuthorizationRef authorization, const char *executable, bool maintenance, FILE **channel) {
    // Maintenance has its own administrator authorization and control channel.
    char maintenanceArgument[] = "--maintenance";
    char *arguments[] = { maintenance ? maintenanceArgument : NULL, NULL };
    return AuthorizationExecuteWithPrivileges(authorization, executable, kAuthorizationFlagDefaults,
                                               arguments, channel);
}
