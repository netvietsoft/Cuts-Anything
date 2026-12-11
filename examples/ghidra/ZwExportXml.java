//Exports the current program as Ghidra XML for `cuts interop-import`.
//Headless: -postScript ZwExportXml.java <output.xml>. In the Script Manager it asks for the file.
//The file is the same one File > Export Program > XML writes.
//@category cuts
import ghidra.app.script.GhidraScript;
import ghidra.app.util.exporter.XmlExporter;
import java.io.File;

public class ZwExportXml extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        File out = args.length > 0 ? new File(args[0]) : askFile("XML file for cuts", "Export");
        XmlExporter exporter = new XmlExporter();
        boolean ok = exporter.export(out, currentProgram, null, monitor);
        println("ZW_EXPORT " + ok + " " + out);
    }
}
