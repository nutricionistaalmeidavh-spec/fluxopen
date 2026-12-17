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
                        string relative=file.FullName.Substring(prefix.Length);
                        string content=File.ReadAllText(file.FullName);
                        if(content.IndexOf('\0')>=0){report.skipped++;continue;}
                        report.inspected++;
                        if(content.Contains("-----BEGIN PRIVATE KEY-----") || content.Contains("-----BEGIN RSA PRIVATE KEY-----") || content.Contains("-----BEGIN OPENSSH PRIVATE KEY-----"))
                            Add(report,relative,"Alta","private-key","Chave privada no projeto. Verifique se foi versionada e, se necessário, faça a rotação.");
                        if(env && !name.EndsWith(".example") && !name.EndsWith(".sample") && !name.EndsWith(".template"))
                            Add(report,relative,"Revisar","local-env","Confira se o arquivo de ambiente está excluído do controle de versão.");
                        if(Regex.IsMatch(content,@"(?im)^\s*(?:export\s+)?(?:password|api_key|secret_key|access_token|client_secret)\s*[:=]\s*['""]?[a-z0-9_+/.-]{12,}",RegexOptions.None,TimeSpan.FromMilliseconds(250)))
                            Add(report,relative,"Alta","literal-secret","Possível credencial escrita diretamente no arquivo. Revise o valor e use armazenamento seguro.");
                        if(Regex.IsMatch(content,@"(?im)^\s*(?:debug\s*[:=]\s*(?:true|1)|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*0)\s*$",RegexOptions.None,TimeSpan.FromMilliseconds(250)))
                            Add(report,relative,"Revisar","dev-settings","Confira se a configuração de desenvolvimento está desativada em produção.");
                        if(report.findings.Count>=10000) throw new InvalidDataException("Limite de alertas atingido. Selecione uma subpasta.");
                    } catch(Exception e) {
                        if(!(e is UnauthorizedAccessException || e is IOException || e is RegexMatchTimeoutException) || e is InvalidDataException) throw;
                        report.skipped++;
                    }
                }
            }
            return report;
        }
        static void Add(Report r,string file,string level,string rule,string message) {
            r.findings.Add(new Finding {location=file,severity=level,title=message,ruleId=rule,tool="Blindora"});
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
