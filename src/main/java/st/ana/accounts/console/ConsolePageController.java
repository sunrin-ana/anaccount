package st.ana.accounts.console;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

/**
 * Serves the static console single-page application.
 */
@Controller
public class ConsolePageController {

    @GetMapping("/console")
    public String consolePage() {
        return "forward:/console/index.html";
    }
}
