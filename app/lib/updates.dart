import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:url_launcher/url_launcher.dart';

final _releases = Uri.https('github.com', '/s4turn/pairlink/releases/latest');
final _guide = Uri.https(
  'github.com',
  '/s4turn/pairlink/blob/main/docs/updates.md',
);
final _sourceGuide = _guide.replace(
  fragment: 'one-command-updates-from-source',
);
const _distribution = MethodChannel('org.pairlink/distribution');

Future<bool> _openExternally(Uri url) =>
    launchUrl(url, mode: LaunchMode.externalApplication);

Future<bool> _acceptsPilotApk() async {
  if (defaultTargetPlatform != TargetPlatform.android || !kDebugMode) {
    return false;
  }
  try {
    return await _distribution.invokeMethod<bool>('acceptsPilotApk') ?? false;
  } on Exception {
    return false;
  }
}

class UpdateControls extends StatefulWidget {
  const UpdateControls({super.key, this.open = _openExternally});

  final Future<bool> Function(Uri) open;

  @override
  State<UpdateControls> createState() => _UpdateControlsState();
}

class _UpdateControlsState extends State<UpdateControls> {
  late final Future<bool> _pilotApk = _acceptsPilotApk();
  Uri? _failedUrl;

  Future<void> _open(Uri url) async {
    bool opened;
    try {
      opened = await widget.open(url);
    } on Exception {
      opened = false;
    }
    if (mounted) setState(() => _failedUrl = opened ? null : url);
  }

  @override
  Widget build(BuildContext context) {
    final installed = switch ((appBuildName, appBuildNumber)) {
      (final String version, final String build) =>
        'Installed $version (build $build)',
      (final String version, _) => 'Installed $version',
      _ => 'Installed version unavailable',
    };
    return FutureBuilder<bool>(
      future: _pilotApk,
      builder: (context, snapshot) {
        final (message, url, label) = switch (defaultTargetPlatform) {
          TargetPlatform.android when snapshot.data == true => (
            'Install the Android ARM64 pilot APK over this app and choose Update to keep your vault.',
            _releases,
            'View latest release',
          ),
          TargetPlatform.android => (
            'Update through the store or developer that signed this installation. Keep this app installed to retain your vault.',
            _guide,
            'Update instructions',
          ),
          TargetPlatform.iOS => (
            'Update through the Apple signing channel that supplied this app. A signed iPhone build is required.',
            _guide,
            'Update instructions',
          ),
          TargetPlatform.macOS when kReleaseMode => (
            'Use an update from the developer who signed this Mac edition. The public source updater builds the separate development edition.',
            _guide,
            'Update instructions',
          ),
          TargetPlatform.macOS => (
            'Update this Mac development edition from source. Keep the current copy until you verify your device ID in the new build.',
            _sourceGuide,
            'Source update instructions',
          ),
          _ => (
            'Build the latest tagged release for this computer.',
            _sourceGuide,
            'Source update instructions',
          ),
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
            Text(message),
            const SizedBox(height: 12),
            OutlinedButton.icon(
              onPressed: () => _open(url),
              icon: const Icon(Icons.open_in_new),
              label: Text(label),
            ),
            if (_failedUrl == url) ...[
              const SizedBox(height: 8),
              const Text('Open this link in your browser.'),
              SelectableText(url.toString()),
              TextButton(
                onPressed: () async {
                  await Clipboard.setData(ClipboardData(text: url.toString()));
                  if (context.mounted) {
                    ScaffoldMessenger.of(context).showSnackBar(
                      const SnackBar(content: Text('Update link copied.')),
                    );
                  }
                },
                child: const Text('Copy update link'),
              ),
            ],
          ],
        );
      },
    );
  }
}
