import ghidra.GhidraApplicationLayout;
import ghidra.GhidraLaunchable;
import ghidra.base.project.GhidraProject;
import ghidra.framework.Application;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import ghidra.util.task.TaskMonitor;
import java.io.File;
import java.nio.file.Path;

public class WholeMain implements GhidraLaunchable {
    public void launch(GhidraApplicationLayout layout, String[] args) throws Exception {
        Application.initializeApplication(layout, new HeadlessGhidraApplicationConfiguration());
        var reopen = args[0].equals("reopen");
        var source = new File(args[2]);
        var project = reopen ? GhidraProject.openProject(args[1], "fixture", true)
            : GhidraProject.createProject(args[1], "fixture", false);
        try {
            var program = reopen ? project.openProgram("/", source.getName(), true) : project.importProgram(source);
            if (!reopen) {
                System.out.println("BENCH_IMPORT_COMPLETE");
                GhidraProject.analyze(program);
                System.out.println("BENCH_ANALYSIS_COMPLETE");
            }
            WholeExport.export(program, Path.of(args[3]), TaskMonitor.DUMMY, System.out::println);
            if (!reopen) {
                project.saveAs(program, "/", source.getName(), false);
                System.out.println("BENCH_PROJECT_SAVED");
            }
        } finally {
            project.close();
        }
    }
}
