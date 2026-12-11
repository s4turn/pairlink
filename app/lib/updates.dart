import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:url_launcher/url_launcher.dart';

final _releases = Uri.https('github.com', '/s4turn/pairlink/releases/latest');

Future<bool> _openExternally(Uri url) =>
    launchUrl(url, mode: LaunchMode.externalApplication);

class UpdateControls extends StatefulWidget {
  const UpdateControls({super.key, this.open = _openExternally});

  final Future<bool> Function(Uri) open;

  @override
  State<UpdateControls> createState() => _UpdateControlsState();
}

class _UpdateControlsState extends State<UpdateControls> {
  bool _showLink = false;

  Future<void> _viewRelease() async {
    bool opened;
    try {
      opened = await widget.open(_releases);
    } on Exception {
      opened = false;
    }
    if (mounted) setState(() => _showLink = !opened);
  }

  @override
  Widget build(BuildContext context) {
    final installed = switch ((appBuildName, appBuildNumber)) {
      (final String version, final String build) =>
        'Installed $version (build $build)',
      (final String version, _) => 'Installed $version',
      _ => 'Installed version unavailable',
    };
    final instructions = switch (defaultTargetPlatform) {
      TargetPlatform.android => 'Install the APK over your current app. Keep Pairlink installed to preserve your vault.',
      TargetPlatform.macOS => 'Quit Pairlink and replace the app with the same edition from the new release.',
      TargetPlatform.iOS =>
        'iPhone updates require a signed build from your pilot organizer.',
      _ => 'Follow the installation instructions for your platform in the release notes.',
    };
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        const Text(
          'Updates',
          style: TextStyle(fontSize: 18, fontWeight: FontWeight.w700),
        ),
        const SizedBox(height: 6),
        Text(installed),
        const SizedBox(height: 8),
        Text(instructions),
        const Text('Sign in to GitHub with the account invited to Pairlink.'),
        const SizedBox(height: 12),
        OutlinedButton.icon(
          onPressed: _viewRelease,
          icon: const Icon(Icons.open_in_new),
          label: const Text('View latest release'),
        ),
        if (_showLink) ...[
          const SizedBox(height: 8),
          const Text('Open this link in your browser:'),
          SelectableText(_releases.toString()),
          TextButton(
            onPressed: () async {
              await Clipboard.setData(
                ClipboardData(text: _releases.toString()),
              );
              if (context.mounted) {
                ScaffoldMessenger.of(context).showSnackBar(
                  const SnackBar(content: Text('Release link copied.')),
                );
              }
            },
            child: const Text('Copy release link'),
          ),
        ],
      ],
    );
  }
}
