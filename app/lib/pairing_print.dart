import 'dart:math';
import 'dart:typed_data';

import 'package:pdf/pdf.dart';
import 'package:pdf/widgets.dart' as pw;

const pairingPrintReminder =
    'Keep this code hidden. Destroy the printout after use.';

Future<Uint8List> buildPairingPrintPage(
  PdfPageFormat format,
  String code,
  String instruction,
) {
  final document = pw.Document(title: 'Pairlink pairing code');
  final width = format.width - format.marginLeft - format.marginRight;
  final height = format.height - format.marginTop - format.marginBottom;
  final margin = min(36.0, min(width, height) / 12);
  document.addPage(
    pw.Page(
      pageFormat: format,
      margin: pw.EdgeInsets.fromLTRB(
        format.marginLeft + margin,
        format.marginTop + margin,
        format.marginRight + margin,
        format.marginBottom + margin,
      ),
      build: (_) => pw.Center(
        child: pw.FittedBox(
          fit: pw.BoxFit.scaleDown,
          child: pw.SizedBox(
            width: 264,
            child: pw.Column(
              mainAxisSize: pw.MainAxisSize.min,
              children: [
                pw.Text(
                  'Pairlink pairing code',
                  style: pw.TextStyle(
                    fontSize: 19,
                    fontWeight: pw.FontWeight.bold,
                  ),
                ),
                pw.SizedBox(height: 10),
                pw.Text(instruction, textAlign: pw.TextAlign.center),
                pw.SizedBox(height: 6),
                pw.Padding(
                  padding: const pw.EdgeInsets.all(20),
                  child: pw.BarcodeWidget(
                    barcode: pw.Barcode.qrCode(),
                    data: code,
                    width: 216,
                    height: 216,
                    drawText: false,
                  ),
                ),
                pw.Text(
                  pairingPrintReminder,
                  textAlign: pw.TextAlign.center,
                  style: pw.TextStyle(
                    fontSize: 12,
                    fontWeight: pw.FontWeight.bold,
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    ),
  );
  return document.save();
}
