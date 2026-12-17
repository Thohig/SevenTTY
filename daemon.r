/* Resources of SevenTTYd, the background-only sshd (DAEMON.md step 4).
   No menus, dialogs, alerts or fonts: it has no user interface.  Not
   resources.r, whose bundle claims the terminal's creator 'SSH7'. */

#include "constants.r"
#include "icons.r"

#include "Processes.r"
#include "MacTypes.r"
#include "Finder.r"

/* overrides the SIZE (-1) of RetroPPCAPPL.r, which Rez reads first.
   Field order as in RIncludes/Processes.r */
resource 'SIZE' (-1) {
	reserved,
	ignoreSuspendResumeEvents,
	reserved,
	canBackground,
	needsActivateOnFGSwitch,
	onlyBackground,
	dontGetFrontClicks,
	ignoreChildDiedEvents,
	is32BitCompatible,
	isHighLevelEventAware,
	onlyLocalHLEvents,
	notStationeryAware,
	dontUseTextEditServices,
	reserved,
	reserved,
	reserved,
	DAEMON_PREFERRED_PARTITION,
	DAEMON_MINIMUM_PARTITION
};

resource 'vers' (1, purgeable) {
	APP_VERSION_MAJOR, APP_VERSION_MINOR,
	APP_RELEASE_TYPE, APP_VERSION_PRERELEASE,
	APP_RELEASE_REGION,
	APP_VERSION,
	APP_LONG_VERSION
};

resource 'vers' (2, purgeable) {
	APP_VERSION_MAJOR, APP_VERSION_MINOR,
	APP_RELEASE_TYPE, APP_VERSION_PRERELEASE,
	APP_RELEASE_REGION,
	APP_VERSION,
	"SevenTTY sshd, background only"
};

/* signature resource */
type DAEMON_CREATOR as 'STR ';
resource DAEMON_CREATOR (0, purgeable) {
	"SevenTTY sshd " APP_VERSION " - background SSH server for classic Mac OS"
};

/* application -> icon (the terminal's icon for now) */
resource 'FREF' (APP_ICON, purgeable) {
	'APPL', 0, ""
};

resource 'BNDL' (128, purgeable) {
	DAEMON_CREATOR, 0,
	{
		'ICN#', {0, APP_ICON},
		'FREF', {0, APP_ICON}
	}
};
