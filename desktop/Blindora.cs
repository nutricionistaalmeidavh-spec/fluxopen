using System;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using System.Reflection;

namespace Blindora {
    public class Window : Form {
        readonly string history=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"Blindora","Historico");
        readonly ComboBox records=new ComboBox();
        readonly ListView rows=new ListView();
        readonly Label summary=new Label();
        readonly Label detail=new Label();
        readonly Button scan=new Button(), import=new Button(), export=new Button();
        readonly Color ink=Color.FromArgb(19,37,57), teal=Color.FromArgb(0,107,94);
        Report selected;
        CancellationTokenSource running;
        [STAThread]
        public static void Main() {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new Window());
        }
        public Window() {
            Text="Blindora Local";
            Icon=Icon.ExtractAssociatedIcon(Assembly.GetExecutingAssembly().Location);
            Font=new Font("Segoe UI",10);
            AutoScaleMode=AutoScaleMode.Dpi;
            BackColor=Color.FromArgb(244,247,249);
            ForeColor=ink;
            StartPosition=FormStartPosition.CenterScreen;
            MinimumSize=new Size(790,530);
            ClientSize=new Size(1000,650);
            var header=new Panel {Dock=DockStyle.Top,Height=85,BackColor=ink};
            var brand=new Label {Text="Blindora",ForeColor=Color.White,Font=new Font("Segoe UI",21,FontStyle.Bold),AutoSize=true,Location=new Point(23,18)};
            var tag=new Label {Text="Análise local de projetos",ForeColor=Color.FromArgb(181,213,217),AutoSize=true,Location=new Point(174,34)};
            header.Controls.AddRange(new Control[]{brand,tag});
            var layout=new TableLayoutPanel {Dock=DockStyle.Fill,Padding=new Padding(22,12,22,14),ColumnCount=1,RowCount=6};
            layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
            foreach(int height in new[]{56,32,40,44,0,82})
                layout.RowStyles.Add(height==0?new RowStyle(SizeType.Percent,100):new RowStyle(SizeType.Absolute,height));
            var actions=new FlowLayoutPanel {Dock=DockStyle.Fill,WrapContents=false};
            ActionButton(actions,scan,"Analisar pasta",true);
            ActionButton(actions,import,"Importar JSON",false);
            ActionButton(actions,export,"Exportar relatório",false);
            export.Enabled=false;
            layout.Controls.Add(actions);
            layout.Controls.Add(new Label {Text="Histórico neste computador",Dock=DockStyle.Fill,TextAlign=ContentAlignment.BottomLeft});
            records.DropDownStyle=ComboBoxStyle.DropDownList;
            records.Dock=DockStyle.Fill;
            records.SelectedIndexChanged+=delegate {ReadSelected();};
            layout.Controls.Add(records);
            summary.Text="Selecione uma pasta do projeto ou importe um relatório da Blindora.";
            summary.TextAlign=ContentAlignment.MiddleLeft;
            summary.Dock=DockStyle.Fill;
            summary.AutoEllipsis=true;
            layout.Controls.Add(summary);
            rows.Dock=DockStyle.Fill;
            rows.View=View.Details;
            rows.BorderStyle=BorderStyle.FixedSingle;
            rows.FullRowSelect=true;
            rows.HideSelection=false;
            rows.MultiSelect=false;
            rows.Columns.Add("Prioridade",100);
            rows.Columns.Add("Origem",115);
            rows.Columns.Add("Arquivo",250);
            rows.Columns.Add("O que revisar",425);
            rows.Resize+=delegate {rows.Columns[2].Width=(int)(rows.Width*.29);rows.Columns[3].Width=Math.Max(220,rows.Width-245-rows.Columns[2].Width);};
            rows.SelectedIndexChanged+=delegate {
                if(rows.SelectedItems.Count==1) {
                    var item=(Finding)rows.SelectedItems[0].Tag;
                    detail.Text=item.location+"   ·   "+item.ruleId+Environment.NewLine+item.title;
                }
            };
            layout.Controls.Add(rows);
            detail.Dock=DockStyle.Fill;
            detail.Padding=new Padding(0,10,0,0);
            detail.AutoEllipsis=true;
            detail.Text="A revisão local procura chaves privadas, possíveis credenciais e configurações de desenvolvimento. Os arquivos permanecem no computador.";
            layout.Controls.Add(detail);
            Controls.Add(layout);
            Controls.Add(header);
            scan.Click+=async delegate {
                if(running!=null){running.Cancel();return;}
                using(var dialog=new FolderBrowserDialog {Description="Selecione a pasta do projeto para revisão local",ShowNewFolderButton=false}) {
                    if(dialog.ShowDialog()==DialogResult.OK) await Run(dialog.SelectedPath,false);
                }
            };
            import.Click+=async delegate {
                using(var dialog=new OpenFileDialog {Filter="Relatório normalizado (*.json)|*.json"}) {
                    if(dialog.ShowDialog()==DialogResult.OK) await Run(dialog.FileName,true);
                }
            };
            export.Click+=delegate {
                using(var dialog=new SaveFileDialog {Filter="Relatório Blindora (*.json)|*.json",FileName="Blindora-"+DateTime.Now.ToString("yyyyMMdd-HHmmss")+".json"}) {
                    if(dialog.ShowDialog()==DialogResult.OK) {
                        try { File.WriteAllText(dialog.FileName,Review.Json().Serialize(selected)); }
                        catch(Exception){MessageBox.Show("Não foi possível gravar o relatório. Escolha outra pasta.");}
                    }
                }
            };
            FormClosing+=delegate {if(running!=null)running.Cancel();};
            RefreshHistory();
        }
        void ActionButton(FlowLayoutPanel panel,Button button,string caption,bool primary) {
            button.Text=caption;
            button.Size=new Size(168,40);
            button.Margin=new Padding(3,4,8,4);
            button.FlatStyle=FlatStyle.Flat;
            button.FlatAppearance.BorderColor=primary?teal:Color.FromArgb(195,207,217);
            button.BackColor=primary?teal:Color.White;
            button.ForeColor=primary?Color.White:ink;
            button.Cursor=Cursors.Hand;
            panel.Controls.Add(button);
        }
        async Task Run(string path,bool isImport) {
            running=new CancellationTokenSource();
            var token=running.Token;
            scan.Text="Cancelar";
            records.Enabled=import.Enabled=export.Enabled=false;
            summary.Text=isImport?"Lendo relatório…":"Analisando arquivos locais…";
            try {
                var result=await Task.Run(()=>isImport?Review.Import(path):Review.Scan(path,token));
                token.ThrowIfCancellationRequested();
                Review.Save(result,history);
                RefreshHistory();
            } catch(OperationCanceledException){ReadSelected(); summary.Text="Operação cancelada.";}
            catch(Exception ex) {
                ReadSelected();
                summary.Text="Não foi possível concluir a operação.";
                MessageBox.Show(ex is InvalidDataException?ex.Message:"Verifique o formato do relatório e as permissões da pasta.","Blindora");
            } finally {
                running.Dispose();
                running=null;
                scan.Text="Analisar pasta";
                records.Enabled=import.Enabled=true;
                export.Enabled=selected!=null;
            }
        }
        void RefreshHistory() {
            records.Items.Clear();
            if(!Directory.Exists(history))return;
            foreach(string path in Directory.GetFiles(history,"*.json").OrderByDescending(p=>p)) {
                try {
                    var r=Review.Json().Deserialize<Report>(File.ReadAllText(path));
                    records.Items.Add(new Entry {Path=path,Label=r.date+"    •    "+r.project+"    •    "+r.findings.Count+" alerta(s)"});
                } catch(Exception){continue;}
            }
            if(records.Items.Count>0)records.SelectedIndex=0;
        }
        void ReadSelected() {
            rows.Items.Clear();
            selected=null;
            export.Enabled=false;
            if(records.SelectedItem==null)return;
            try {
                var entry=(Entry)records.SelectedItem;
                selected=Review.Json().Deserialize<Report>(File.ReadAllText(entry.Path));
                summary.Text=(selected.imported?"Relatório importado":selected.inspected+" arquivos lidos   ·   "+selected.skipped+" itens ignorados")+"   ·   "+selected.findings.Count+" alertas";
                detail.Text="Selecione um alerta para ver os detalhes. A revisão cobre apenas os tipos de arquivo e regras suportados.";
                rows.BeginUpdate();
                foreach(var item in selected.findings) {
                    var row=new ListViewItem(new[]{Review.Level(item.severity),item.tool=="blindora"?"Blindora":item.tool,item.location+(item.line>0?":"+item.line:""),item.title}) {Tag=item};
                    rows.Items.Add(row);
                }
                export.Enabled=true;
            } catch(Exception){summary.Text="Relatório indisponível.";selected=null;}
            finally {rows.EndUpdate();}
        }
        class Entry {
            public string Path,Label;
            public override string ToString(){return Label;}
        }
    }
}
