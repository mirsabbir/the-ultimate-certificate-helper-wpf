using System;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using System.Windows;
using Microsoft.Win32;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using System.Diagnostics;
using X509Certificate = Org.BouncyCastle.X509.X509Certificate;
using System.IO;
using System.Text.RegularExpressions;

namespace UltimateCertificateHelper
{
    public partial class MainWindow : Window
    {
        private string _inputPath;
        private byte[] _inputBytes;

        public MainWindow()
        {
            InitializeComponent();
            InputFormatCombo.SelectedIndex = 0;
            OutputFormatCombo.SelectedIndex = 0;
        }

        private void BtnOpenInput_Click(object sender, RoutedEventArgs e)
        {
            var ofd = new OpenFileDialog();
            ofd.Filter = "All files|*.*|PEM|*.pem;*.crt;*.cer|PFX|*.pfx;*.p12|JKS|*.jks";
            if (ofd.ShowDialog() == true)
            {
                _inputPath = ofd.FileName;
                TxtInputFile.Text = _inputPath;
                _inputBytes = File.ReadAllBytes(_inputPath);
                TxtStatus.Text = "Loaded input";
            }
        }

        private async void BtnConvert_Click(object sender, RoutedEventArgs e)
        {
            TxtStatus.Text = "Processing...";
            BtnConvert.IsEnabled = false;
            try
            {
                var inputFormat = (InputFormatCombo.SelectedItem as System.Windows.Controls.ComboBoxItem).Content.ToString();
                var outputFormat = (OutputFormatCombo.SelectedItem as System.Windows.Controls.ComboBoxItem).Content.ToString();
                var inputPassword = InputPasswordBox.Password;
                var outputPassword = OutputPasswordBox.Password;

                var parsed = await Task.Run(() => ParseInput(_inputPath, _inputBytes, inputFormat, inputPassword));
                if (parsed == null)
                {
                    TxtStatus.Text = "Failed to parse input";
                    return;
                }

                // Prompt where to save
                var sfd = new SaveFileDialog();
                sfd.FileName = "output";
                switch (outputFormat)
                {
                    case string a when a.StartsWith("Only Cert"): sfd.Filter = "PEM Cert|*.pem;*.crt;*.cer"; break;
                    case string a when a.StartsWith("Cert + Private"): sfd.Filter = "PEM|*.pem"; break;
                    case string a when a.StartsWith("Pfx"): sfd.Filter = "PFX|*.pfx"; break;
                    case string a when a.StartsWith("JKS"): sfd.Filter = "JKS|*.jks"; break;
                    default: sfd.Filter = "All|*.*"; break;
                }

                if (sfd.ShowDialog() != true)
                {
                    TxtStatus.Text = "Cancelled";
                    return;
                }

                var outPath = sfd.FileName;

                var ok = await Task.Run(() => CreateOutput(parsed, outputFormat, outputPassword, outPath));
                TxtStatus.Text = ok ? "Saved: " + outPath : "Failed to create output";
            }
            catch (Exception ex)
            {
                TxtStatus.Text = "Error: " + ex.Message;
            }
            finally
            {
                BtnConvert.IsEnabled = true;
            }
        }

        private class ParsedInput
        {
            public AsymmetricKeyParameter PrivateKey; // can be null
            public X509Certificate[] Chain; // leaf first
            public X509Certificate CertOnly; // shorthand
            public byte[] RawPfx; // if input was pfx
            public string SourceFileName; // sanitized base name for alias generation
        }

        private ParsedInput ParseInput(string path, byte[] bytes, string formatLabel, string password)
        {
            try
            {
                var parsedBaseName = string.IsNullOrEmpty(path) ? "import" : Path.GetFileNameWithoutExtension(path);

                if (formatLabel.StartsWith("Only Cert"))
                {
                    // Try PEM
                    using (var mem = new MemoryStream(bytes))
                    using (var sr = new StreamReader(mem))
                    {
                        var pem = new PemReader(sr);
                        var obj = pem.ReadObject();
                        if (obj is Org.BouncyCastle.X509.X509Certificate cert)
                        {
                            return new ParsedInput { CertOnly = cert, Chain = new[] { cert }, SourceFileName = parsedBaseName };
                        }
                        else
                        {
                            // try load as DER
                            var cert2 = new X509CertificateParser().ReadCertificate(bytes);
                            return new ParsedInput { CertOnly = cert2, Chain = new[] { cert2 }, SourceFileName = parsedBaseName };
                        }
                    }
                }
                else if (formatLabel.Contains("Private key") && !formatLabel.Contains("Unencrypted"))
                {
                    using (var mem = new MemoryStream(bytes))
                    {
                        // FIRST PASS: read encrypted private key
                        using (var srKey = new StreamReader(mem, leaveOpen: true))
                        {
                            var pr = new PemReader(srKey, new PasswordFinder(password));
                            var keyObj = pr.ReadObject();

                            AsymmetricKeyParameter key = null;
                            if (keyObj is AsymmetricCipherKeyPair kp) key = kp.Private;
                            else if (keyObj is AsymmetricKeyParameter ak) key = ak;

                            // SECOND PASS: Read certificates
                            mem.Position = 0;  // rewind stream

                            using (var srCert = new StreamReader(mem, leaveOpen: true))
                            {
                                var pemReader2 = new PemReader(srCert);

                                var certs = new System.Collections.Generic.List<X509Certificate>();
                                object o;
                                while ((o = pemReader2.ReadObject()) != null)
                                {
                                    if (o is X509Certificate c)
                                        certs.Add(c);
                                }

                                return new ParsedInput
                                {
                                    PrivateKey = key,
                                    Chain = certs.ToArray(),
                                    CertOnly = certs.FirstOrDefault(),
                                    SourceFileName = parsedBaseName
                                };
                            }
                        }
                    }
                }
                else if (formatLabel.Contains("Unencrypted private key"))
                {
                    // PEM with private key in clear + cert
                    using (var mem = new MemoryStream(bytes))
                    using (var sr = new StreamReader(mem))
                    {
                        var pem = new PemReader(sr);
                        object o;
                        AsymmetricKeyParameter key = null;
                        var certs = new System.Collections.Generic.List<X509Certificate>();
                        while ((o = pem.ReadObject()) != null)
                        {
                            if (o is AsymmetricCipherKeyPair kp) key = kp.Private;
                            else if (o is AsymmetricKeyParameter ak && ak.IsPrivate) key = ak;
                            else if (o is X509Certificate c) certs.Add(c);
                        }
                        return new ParsedInput { PrivateKey = key, Chain = certs.ToArray(), CertOnly = certs.FirstOrDefault(), SourceFileName = parsedBaseName };
                    }
                }
                else if (formatLabel.StartsWith("Pfx"))
                {
                    // Load PKCS12
                    var store = new Pkcs12Store(new MemoryStream(bytes), password?.ToCharArray());

                    // enumerate aliases
                    foreach (string alias in store.Aliases)
                    {
                        if (store.IsKeyEntry(alias))
                        {
                            AsymmetricKeyEntry keyEntry = store.GetKey(alias);
                            var privateKey = keyEntry.Key; // THIS is the private key (AsymmetricKeyParameter)

                            var certChain = store
                                .GetCertificateChain(alias)?
                                .Select(c => c.Certificate)
                                .ToArray();

                            return new ParsedInput
                            {
                                PrivateKey = privateKey,  // <-- FIXED
                                Chain = certChain,
                                RawPfx = bytes,
                                SourceFileName = parsedBaseName
                            };
                        }
                    }

                    // If no key entries, treat it as cert-only PFX
                    var certs = store.Aliases
                        .Cast<string>()
                        .Select(a => store.GetCertificate(a)?.Certificate)
                        .Where(x => x != null)
                        .ToArray();

                    return new ParsedInput
                    {
                        Chain = certs,
                        RawPfx = bytes,
                        SourceFileName = parsedBaseName
                    };
                }

                else if (formatLabel.StartsWith("JKS"))
                {
                    // Best-effort: try to convert JKS to PKCS12 using keytool (requires Java)
                    // Save temp file
                    var tmp = Path.GetTempFileName();
                    File.WriteAllBytes(tmp, bytes);
                    var tmpPkcs12 = Path.GetTempFileName();
                    File.Delete(tmpPkcs12); // will use as .p12

                    // keytool command: keytool -importkeystore -srckeystore store.jks -srcstorepass <pw> -destkeystore out.p12 -deststoretype PKCS12 -deststorepass <pw2>
                    var jksPass = password ?? "";
                    var destPass = jksPass; // reuse if user didn't provide separate

                    var psi = new ProcessStartInfo("keytool")
                    {
                        Arguments = $"-importkeystore -srckeystore {Q(tmp)} -srcstorepass {Q(jksPass)} -destkeystore {Q(tmpPkcs12)} -deststoretype PKCS12 -deststorepass {Q(destPass)} -noprompt",
                        RedirectStandardOutput = true,
                        RedirectStandardError = true,
                        UseShellExecute = false,
                        CreateNoWindow = true
                    };
                    try
                    {
                        var p = Process.Start(psi);
                        p.WaitForExit(15000);
                        var outp = p.StandardOutput.ReadToEnd();
                        var err = p.StandardError.ReadToEnd();
                        if (p.ExitCode == 0 && File.Exists(tmpPkcs12))
                        {
                            var p12Bytes = File.ReadAllBytes(tmpPkcs12);
                            // now parse as pkcs12
                            return ParseInput(tmpPkcs12, p12Bytes, "Pfx + password", destPass);
                        }
                        else
                        {
                            // fail: return null with message
                            Dispatcher.Invoke(() => MessageBox.Show("Unable to convert JKS using keytool. Ensure Java is installed and keytool is in PATH. keytool output:\n" + err));
                            return null;
                        }
                    }
                    catch (Exception ex)
                    {
                        Dispatcher.Invoke(() => MessageBox.Show("Error invoking keytool: " + ex.Message + "\nIf you cannot run keytool, convert the JKS to P12 using Java keytool or provide PKCS12/PFX directly."));
                        return null;
                    }
                    finally
                    {
                        try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
                    }
                }

                return null;
            }
            catch (Exception ex)
            {
                Dispatcher.Invoke(() => MessageBox.Show("Parse error: " + ex.Message));
                return null;
            }
        }

        private bool CreateOutput(ParsedInput p, string outputFormat, string password, string outPath)
        {
            try
            {
                if (outputFormat.StartsWith("Only Cert"))
                {
                    if (p.Chain == null || p.Chain.Length == 0) throw new InvalidOperationException("No certificate available");
                    var cert = p.Chain[0];
                    var pem = new StringBuilder();
                    using (var sw = new StringWriter(pem))
                    {
                        var pw = new PemWriter(sw);
                        pw.WriteObject(cert);
                    }
                    File.WriteAllText(outPath, pem.ToString());
                    return true;
                }
                else if (outputFormat.Contains("Cert + Private key Encrypted"))
                {
                    if (p.PrivateKey == null)
                        throw new InvalidOperationException("No private key available");

                    using (var sw = new StreamWriter(outPath))
                    {
                        var pemWriter = new PemWriter(sw);

                        // Create encrypted PKCS#8 object
                        var gen = new Pkcs8Generator(p.PrivateKey, Pkcs8Generator.PbeSha1_3DES);
                        gen.Password = password.ToCharArray();

                        var encryptedObj = gen.Generate();

                        // Write encrypted private key
                        pemWriter.WriteObject(encryptedObj);

                        // Write certs
                        if (p.Chain != null)
                        {
                            foreach (var cert in p.Chain)
                                pemWriter.WriteObject(cert);
                        }
                    }

                    return true;
                }

                else if (outputFormat.Contains("Unencrypted private key"))
                {
                    if (p.PrivateKey == null) throw new InvalidOperationException("No private key available");
                    using (var sw = new StreamWriter(outPath))
                    {
                        var pemWriter = new PemWriter(sw);
                        pemWriter.WriteObject(p.PrivateKey);
                        foreach (var c in p.Chain ?? new X509Certificate[] { }) pemWriter.WriteObject(c);
                    }
                    return true;
                }
                else if (outputFormat.StartsWith("Pfx"))
                {
                    var store = new Pkcs12StoreBuilder().Build();
                    // create alias
                    var alias = GetAliasForParsedInput(p);
                    X509CertificateEntry[] chain = null;
                    if (p.Chain != null && p.Chain.Length > 0)
                        chain = p.Chain.Select(c => new X509CertificateEntry(c)).ToArray();

                    if (p.PrivateKey != null)
                    {
                        store.SetKeyEntry(alias, new AsymmetricKeyEntry(p.PrivateKey), chain);
                    }
                    else if (p.Chain != null && p.Chain.Length > 0)
                    {
                        // certificate only
                        store.SetCertificateEntry(alias, new X509CertificateEntry(p.Chain[0]));
                    }

                    using (var ms = new MemoryStream())
                    {
                        store.Save(ms, (password ?? string.Empty).ToCharArray(), new SecureRandom());
                        File.WriteAllBytes(outPath, ms.ToArray());
                        return true;
                    }
                }
                else if (outputFormat.StartsWith("JKS"))
                {
                    var tmpP12 = Path.GetTempFileName();
                    File.Delete(tmpP12);

                    var ok = CreateOutput(p, "Pfx + password", password, tmpP12);
                    if (!ok) return false;

                    var destPass = password ?? "changeit";
                    var alias = GetAliasForParsedInput(p);

                    var hasPrivateKey = p.PrivateKey != null;

                    // Build keytool args differently
                    string args;

                    if (hasPrivateKey)
                    {
                        // private key exists ? key entry import
                        args = $"-importkeystore -srckeystore {Q(tmpP12)} " +
                               $"-srcstoretype PKCS12 -srcstorepass {Q(password)} " +
                               $"-srcalias {Q(alias)} " +
                               $"-destkeystore {Q(outPath)} " +
                               $"-deststorepass {Q(destPass)} " +
                               $"-deststoretype JKS -noprompt";
                    }
                    else
                    {
                        // CERT ONLY path
                        string tmpCert = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".cer");

                        // write real X509 cert bytes
                        File.WriteAllBytes(tmpCert, p.Chain[0].GetEncoded());

                        args =
                            $"-importcert -file {Q(tmpCert)} " +
                            $"-keystore {Q(outPath)} " +
                            $"-storepass {Q(destPass)} " +
                            $"-alias {Q(alias)} -noprompt";
                    }

                    var psi = new ProcessStartInfo("keytool")
                    {
                        Arguments = args,
                        RedirectStandardOutput = true,
                        RedirectStandardError = true,
                        UseShellExecute = false,
                        CreateNoWindow = true
                    };

                    try
                    {
                        var pproc = Process.Start(psi);
                        pproc.WaitForExit(15000);
                        var err = pproc.StandardError.ReadToEnd();
                        var outp = pproc.StandardOutput.ReadToEnd();

                        if (pproc.ExitCode == 0)
                            return true;

                        Dispatcher.Invoke(() => MessageBox.Show("keytool failed:\n" + err + "\n" + outp));
                        return false;
                    }
                    finally
                    {
                        try { if (File.Exists(tmpP12)) File.Delete(tmpP12); } catch { }
                    }
                }


                return false;
            }
            catch (Exception ex)
            {
                Dispatcher.Invoke(() => MessageBox.Show("Create output failed: " + ex.Message));
                return false;
            }
        }

        private static string Q(string s)
        {
            if (string.IsNullOrEmpty(s)) return "\"\"";
            return "\"" + s.Replace("\"", "\\\"") + "\"";
        }

        private static string GetAliasForParsedInput(ParsedInput p)
        {
            // prefer CN from certificate if available
            try
            {
                if (p?.Chain != null && p.Chain.Length > 0 && !string.IsNullOrEmpty(p.Chain[0].SubjectDN?.ToString()))
                {
                    var subj = p.Chain[0].SubjectDN.ToString();
                    // try extract CN=
                    var m = Regex.Match(subj, "CN=([^,]+)");
                    if (m.Success)
                    {
                        return SanitizeAlias(m.Groups[1].Value);
                    }
                }
            }
            catch { }

            // fallback to source filename
            if (!string.IsNullOrEmpty(p?.SourceFileName))
                return SanitizeAlias(p.SourceFileName);

            return "alias-1";
        }

        private static string SanitizeAlias(string s)
        {
            if (string.IsNullOrEmpty(s)) return "alias-1";
            // keep letters, digits, dash and underscore
            var cleaned = Regex.Replace(s.Trim().ToLowerInvariant(), "[^a-z0-9-_]", "-");
            cleaned = Regex.Replace(cleaned, "-+", "-");
            if (cleaned.Length > 40) cleaned = cleaned.Substring(0, 40);
            if (string.IsNullOrEmpty(cleaned)) return "alias-1";
            return cleaned;
        }

        // password finder helper for PemReader
        private class PasswordFinder : IPasswordFinder
        {
            private readonly char[] _pw;
            public PasswordFinder(string password)
            {
                _pw = (password ?? string.Empty).ToCharArray();
            }
            public char[] GetPassword()
            {
                return _pw;
            }
        }
    }
}
