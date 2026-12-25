using System;
using System.IO;
using System.Collections.Generic;
using System.Web.Script.Serialization;
using System.Text.RegularExpressions;
using System.Text;
using System.Linq;
using System.Threading;

namespace Blindora {
    public class Finding {
        public string severity, location, title, tool, ruleId;
        public int line;
    }
    public class Batch {
        public List<Finding> findings;
    }
    public class Report : Batch {
        public string project, date;
        public int inspected, skipped;
        public bool imported;
        public List<Batch> batches;
    }
    public static class Review {
        static readonly HashSet<string> Excluded = new HashSet<string>(
            new [] {".git","node_modules","bin","obj",".venv","venv","__pycache__","dist","build",".next","vendor"},
            StringComparer.OrdinalIgnoreCase);
        static readonly HashSet<string> Source = new HashSet<string>(
            ".js .jsx .ts .tsx .py .rb .php .go .cs .java .rs .sh .ps1 .config .env .ini .yml .yaml .json .toml .properties .xml .tf .pem .key .conf".Split(' '),
            StringComparer.OrdinalIgnoreCase);
        // Quoted values in code; bare values only in configuration files. References to variables are ignored.
        const string Names=@"(?:[a-z0-9]+[_-])*(?:password|passwd|pwd|senha|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|secret[_-]?key|secretaccesskey|clientsecret|accesstoken)(?:[_-][a-z0-9]+)*";
        static readonly Regex Quoted=Rule(@"(?i)(?<![a-z0-9])[""']?"+Names+@"[""']?\s*(?::\s*[a-z]+\s*)?(?:=>|[:=])\s*[""'](?!\$\{|\{\{|<|https?:)[^\s""']{12,}[""']");
        static readonly Regex Bare=Rule(@"(?im)^\s*(?:export\s+|-\s+)?"+Names+@"\s*[:=]\s*(?!\$|\{\{|<|https?:)[a-z0-9_+/.=~!@#%^&*-]{12,}\s*$");
        static readonly Regex Known=Rule(@"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|sk_live_[0-9A-Za-z]{20,}|xox[abprs]-[0-9A-Za-z-]{20,}|glpat-[0-9A-Za-z_-]{20,})");
        static readonly Regex Dev=Rule(@"(?im)^\s*(?:debug\s*[:=]\s*(?:true|1)|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*[""']?0[""']?)\s*$");
        static readonly HashSet<string> Config=new HashSet<string>(".config .env .ini .yml .yaml .toml .properties .conf".Split(' '),StringComparer.OrdinalIgnoreCase);
        static Regex Rule(string pattern) { return new Regex(pattern,RegexOptions.Compiled|RegexOptions.CultureInvariant,TimeSpan.FromMilliseconds(500)); }
        static int Line(string text,int index) { int n=1; for(int i=0;i<index;i++) if(text[i]=='\n') n++; return n; }
        /// Texts shown to people; files keep the levels understood by the Blindora panel.
        public static string Level(string severity) {
            switch(severity) { case "critical": return "Crítica"; case "high": return "Alta"; case "medium": return "Revisar"; case "low": return "Baixa"; case "info": return "Informativa"; case "warning": return "Confirmar"; default: return severity; }
        }
        public static JavaScriptSerializer Json() {
            return new JavaScriptSerializer {MaxJsonLength=16*1024*1024, RecursionLimit=40};
        }
        static Report Start(string name) {
            return new Report {project=name,date=DateTime.Now.ToString("dd/MM/yyyy HH:mm:ss"),findings=new List<Finding>()};
        }
        public static Report Scan(string root, CancellationToken cancel) {
            var dir = new DirectoryInfo(root);
            if(!dir.Exists || (dir.Attributes & FileAttributes.ReparsePoint)!=0)
                throw new InvalidDataException("Escolha uma pasta local que não seja um link.");
            var report=Start(dir.Name);
            string prefix=dir.FullName.TrimEnd('\\')+"\\";
            var pending=new Stack<DirectoryInfo>();
            pending.Push(dir);
            while(pending.Count>0) {
                cancel.ThrowIfCancellationRequested();
                FileSystemInfo[] entries;
                try { entries=pending.Pop().GetFileSystemInfos(); }
                catch(Exception e) {
                    if(!(e is IOException || e is UnauthorizedAccessException)) throw;
                    report.skipped++;
                    continue;
                }
                foreach(var entry in entries) {
                    cancel.ThrowIfCancellationRequested();
                    try {
                        if((entry.Attributes & (FileAttributes.ReparsePoint|FileAttributes.Offline))!=0) {
                            report.skipped++; continue;
                        }
                        if(entry is DirectoryInfo) {
                            if(Excluded.Contains(entry.Name)) report.skipped++;
                            else pending.Push((DirectoryInfo)entry);
                            continue;
                        }
                        var file=(FileInfo)entry;
                        string name=file.Name.ToLowerInvariant();
                        bool env=name==".env" || name.StartsWith(".env.");
                        if(!env && !Source.Contains(file.Extension) && name!="dockerfile" && name!="requirements.txt") continue;
                        if(file.Length>1024*1024) {report.skipped++; continue;}
                        string relative=file.FullName.Substring(prefix.Length).Replace('\\','/');
                        string content=File.ReadAllText(file.FullName);
                        if(content.IndexOf('\0')>=0){report.skipped++;continue;}
                        report.inspected++;
                        if(content.Contains("-----BEGIN PRIVATE KEY-----") || content.Contains("-----BEGIN RSA PRIVATE KEY-----") || content.Contains("-----BEGIN OPENSSH PRIVATE KEY-----"))
                            Add(report,relative,"high","private-key","Chave privada no projeto. Verifique se foi versionada e, se necessário, faça a rotação.");
                        if(env && !name.EndsWith(".example") && !name.EndsWith(".sample") && !name.EndsWith(".template"))
                            Add(report,relative,"medium","local-env","Confira se o arquivo de ambiente está excluído do controle de versão.");
                        Match secret=Known.Match(content);
                        if(!secret.Success) secret=Quoted.Match(content);
                        if(!secret.Success && (env || Config.Contains(file.Extension))) secret=Bare.Match(content);
                        if(secret.Success)
                            Add(report,relative,"high","literal-secret","Possível credencial escrita diretamente no arquivo. Revise o valor e use armazenamento seguro.",Line(content,secret.Index+secret.Length-1));
                        Match dev=Dev.Match(content);
                        if(dev.Success)
                            Add(report,relative,"medium","dev-settings","Confira se a configuração de desenvolvimento está desativada em produção.",Line(content,dev.Index+dev.Length-1));
                        if(report.findings.Count>=10000) throw new InvalidDataException("Limite de alertas atingido. Selecione uma subpasta.");
                    } catch(Exception e) {
                        if(!(e is UnauthorizedAccessException || e is IOException || e is RegexMatchTimeoutException) || e is InvalidDataException) throw;
                        report.skipped++;
                    }
                }
            }
            return report;
        }
        static void Add(Report r,string file,string level,string rule,string message,int line=0) {
            r.findings.Add(new Finding {location=file,severity=level,title=message,ruleId=rule,tool="blindora",line=line});
        }
        public static Report Import(string path) {
            if(new FileInfo(path).Length>10*1024*1024) throw new InvalidDataException("O JSON deve ter até 10 MB.");
            Report raw=Json().Deserialize<Report>(File.ReadAllText(path));
            if(raw==null || (raw.batches==null && raw.findings==null)) throw new InvalidDataException("Escolha um relatório normalizado da Blindora.");
            var report=Start(Path.GetFileNameWithoutExtension(path));
            report.imported=true;
            foreach(var batch in raw.batches ?? new List<Batch>{raw}) {
                if(batch==null || batch.findings==null) throw new InvalidDataException("Lote inválido.");
                foreach(var item in batch.findings) {
                    if(item==null || new[]{item.title,item.location,item.tool,item.severity,item.ruleId}.Any(v=>String.IsNullOrWhiteSpace(v)||v.Length>1000))
                        throw new InvalidDataException("Alerta inválido no relatório.");
                    report.findings.Add(item);
                }
            }
            return report;
        }
        public static string Save(Report report,string directory) {
            Directory.CreateDirectory(directory);
            var path=Path.Combine(directory,DateTime.UtcNow.ToString("yyyyMMddHHmmssfff")+"-"+Guid.NewGuid().ToString("N")+".json");
            string json=Json().Serialize(report);
            try {
                File.WriteAllText(path+".tmp",json,Encoding.UTF8);
                File.Move(path+".tmp",path);
            } finally { if(File.Exists(path+".tmp")) File.Delete(path+".tmp"); }
            return path;
        }
    }
}
