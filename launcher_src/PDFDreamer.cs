using System;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Windows.Forms;

namespace PDFDreamerLauncher
{
    internal static class Program
    {
        private const long MaxPdfBytes = 150L * 1024L * 1024L;

        private static void FailUser(string message)
        {
            if (Environment.GetEnvironmentVariable("PDFD_HEADLESS") != "1")
            {
                MessageBox.Show(message, "PDF Dreamer — Ouverture refusée", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        private static string FindPythonw()
        {
            string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            string programFilesX86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
            string[] searchBases = new[]
            {
                string.IsNullOrEmpty(localAppData) ? string.Empty : Path.Combine(localAppData, "Programs", "Python"),
                programFiles ?? string.Empty,
                programFilesX86 ?? string.Empty,
            };

            foreach (string pyBase in searchBases)
            {
                if (string.IsNullOrEmpty(pyBase) || !Directory.Exists(pyBase))
                {
                    continue;
                }
                string[] dirs = Directory.GetDirectories(pyBase, "Python3*");
                Array.Sort(dirs, (a, b) =>
                {
                    int va = ParsePythonMinor(Path.GetFileName(a));
                    int vb = ParsePythonMinor(Path.GetFileName(b));
                    if (va != vb)
                    {
                        return vb.CompareTo(va);
                    }
                    return string.Compare(b, a, StringComparison.OrdinalIgnoreCase);
                });
                foreach (string d in dirs)
                {
                    string cand = Path.Combine(d, "pythonw.exe");
                    if (File.Exists(cand))
                    {
                        return cand;
                    }
                }
            }

            string pathEnv = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
            foreach (string entry in pathEnv.Split(new[] { Path.PathSeparator }, StringSplitOptions.RemoveEmptyEntries))
            {
                try
                {
                    string trimmed = entry.Trim().Trim('"');
                    if (string.IsNullOrEmpty(trimmed))
                    {
                        continue;
                    }
                    string cand = Path.Combine(trimmed, "pythonw.exe");
                    if (File.Exists(cand))
                    {
                        return cand;
                    }
                }
                catch
                {
                    // Ignore malformed PATH segments
                }
            }
            return null;
        }

        private static bool HasPdfMagic(string path)
        {
            byte[] buf = new byte[1024];
            using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            {
                int read = fs.Read(buf, 0, buf.Length);
                if (read < 5)
                {
                    return false;
                }
                byte[] needle = Encoding.ASCII.GetBytes("%PDF-");
                for (int i = 0; i <= read - needle.Length; i++)
                {
                    bool match = true;
                    for (int j = 0; j < needle.Length; j++)
                    {
                        if (buf[i + j] != needle[j])
                        {
                            match = false;
                            break;
                        }
                    }
                    if (match)
                    {
                        return true;
                    }
                }
            }
            return false;
        }

        private static int ParsePythonMinor(string name)
        {
            if (string.IsNullOrEmpty(name) || !name.StartsWith("Python3", StringComparison.OrdinalIgnoreCase))
            {
                return -1;
            }
            string tail = name.Substring(7);
            int val;
            return int.TryParse(tail, out val) ? val : -1;
        }

        private static bool HasAnyReparsePointAncestor(string fullPath)
        {
            string root = Path.GetPathRoot(fullPath);
            string cur = Path.GetDirectoryName(fullPath);
            while (!string.IsNullOrEmpty(cur) && !string.Equals(cur, root, StringComparison.OrdinalIgnoreCase))
            {
                FileAttributes dirAttrs = File.GetAttributes(cur);
                if ((dirAttrs & FileAttributes.ReparsePoint) != 0)
                {
                    return true;
                }
                cur = Path.GetDirectoryName(cur);
            }
            return false;
        }

        private static bool TryValidateLocalPdf(string rawArg, out string validatedPath, out string errorMsg)
        {
            validatedPath = null;
            errorMsg = null;

            string trimmed = (rawArg ?? string.Empty).Trim();
            if (trimmed.Length < 5)
            {
                errorMsg = "Chemin PDF invalide ou trop court.";
                return false;
            }
            for (int i = 0; i < trimmed.Length; i++)
            {
                char ch = trimmed[i];
                if (ch < 0x20 || ch == 0x7F || ch == '"')
                {
                    errorMsg = "Caractères interdits dans le chemin PDF.";
                    return false;
                }
            }
            if (trimmed.IndexOf(':', 2) >= 0)
            {
                errorMsg = "Les flux alternatifs NTFS (:) sont refusés par sécurité.";
                return false;
            }
            if (trimmed.StartsWith("\\\\", StringComparison.Ordinal) ||
                trimmed.StartsWith("//", StringComparison.Ordinal) ||
                trimmed.StartsWith("\\\\?\\", StringComparison.Ordinal) ||
                trimmed.StartsWith("\\\\.\\", StringComparison.Ordinal) ||
                trimmed.IndexOf("://", StringComparison.Ordinal) >= 0 ||
                trimmed.StartsWith("file:", StringComparison.OrdinalIgnoreCase))
            {
                errorMsg = "Les chemins réseau UNC et URI distants sont bloqués par sécurité.";
                return false;
            }
            char drive = trimmed[0];
            bool isAsciiLetter = (drive >= 'A' && drive <= 'Z') || (drive >= 'a' && drive <= 'z');
            if (!isAsciiLetter || trimmed[1] != ':' || (trimmed[2] != '\\' && trimmed[2] != '/'))
            {
                errorMsg = "Seuls les chemins locaux complets (ex. C:\\dossier\\fichier.pdf) sont acceptés.";
                return false;
            }

            string fullPath;
            try
            {
                fullPath = Path.GetFullPath(trimmed);
            }
            catch
            {
                errorMsg = "Chemin de fichier PDF invalide.";
                return false;
            }

            if (fullPath.StartsWith("\\\\", StringComparison.Ordinal) ||
                !fullPath.EndsWith(".pdf", StringComparison.OrdinalIgnoreCase))
            {
                errorMsg = "Le fichier cible doit être un PDF local (.pdf).";
                return false;
            }
            if (!File.Exists(fullPath))
            {
                errorMsg = "Le fichier PDF demandé est introuvable.";
                return false;
            }

            try
            {
                FileAttributes attrs = File.GetAttributes(fullPath);
                if ((attrs & FileAttributes.ReparsePoint) != 0 || HasAnyReparsePointAncestor(fullPath))
                {
                    errorMsg = "Les liens symboliques, jonctions et points d'analyse sont refusés.";
                    return false;
                }
                FileInfo info = new FileInfo(fullPath);
                if (info.Length <= 0 || info.Length > MaxPdfBytes)
                {
                    errorMsg = "Le fichier PDF est vide ou dépasse 150 Mo.";
                    return false;
                }
                if (!HasPdfMagic(fullPath))
                {
                    errorMsg = "Ce fichier ne commence pas par un en-tête %PDF- valide.";
                    return false;
                }
            }
            catch
            {
                errorMsg = "Impossible de vérifier l'en-tête local du fichier PDF.";
                return false;
            }

            validatedPath = fullPath;
            return true;
        }

        [STAThread]
        private static int Main(string[] args)
        {
            string baseDir = AppDomain.CurrentDomain.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            string workerScript = Path.Combine(baseDir, "lancer_pdf_dreamer.pyw");
            if (!File.Exists(workerScript))
            {
                FailUser("Script lancer_pdf_dreamer.pyw introuvable à côté de PDFDreamer.exe.");
                return 3;
            }

            string pythonw = FindPythonw();
            if (string.IsNullOrEmpty(pythonw))
            {
                FailUser("Interpréteur pythonw.exe introuvable.");
                return 4;
            }

            string validatedPdf = null;
            if (args != null && args.Length > 0 && !string.IsNullOrWhiteSpace(args[0]))
            {
                string err;
                if (!TryValidateLocalPdf(args[0], out validatedPdf, out err))
                {
                    FailUser(err);
                    return 2;
                }
            }

            string launchArgs = validatedPdf != null
                ? string.Format("-S -B \"{0}\" \"{1}\"", workerScript, validatedPdf)
                : string.Format("-S -B \"{0}\"", workerScript);

            var psi = new ProcessStartInfo
            {
                FileName = pythonw,
                Arguments = launchArgs,
                WorkingDirectory = baseDir,
                UseShellExecute = false,
                CreateNoWindow = true,
            };

            try
            {
                Process.Start(psi);
                return 0;
            }
            catch (Exception ex)
            {
                FailUser("Échec démarrage PDF Dreamer : " + ex.Message);
                return 5;
            }
        }
    }
}
