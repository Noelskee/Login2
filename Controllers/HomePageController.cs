using Microsoft.AspNetCore.Mvc;

namespace Login.Controllers
{
    public class HomePageController : Controller
    {
        public IActionResult Index()
        {
            return View();
        }
    }
}
