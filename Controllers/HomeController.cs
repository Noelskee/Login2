using System.Diagnostics;
using Login.Models;
using Login.Data;
using Login.Helpers;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using System;
using System.Threading.Tasks;

namespace Login.Controllers
{
    public class HomeController : Controller
    {
        private readonly ILogger<HomeController> _logger;
        private readonly ApplicationDbContext _context;

        public HomeController(ILogger<HomeController> logger, ApplicationDbContext context)
        {
            _logger = logger;
            _context = context;
        }

        // GET: Home/Index (Login/Register page)
        public IActionResult Index()
        {
            var viewModel = new IndexViewModel
            {
                LoginInput = new LoginInputModel(),
                RegisterInput = new RegisterInputModel()
            };

            // Load messages from TempData
            if (TempData["Message"] != null)
            {
                var messageType = TempData["MessageType"]?.ToString();
                if (messageType == "success")
                {
                    viewModel.SuccessMessage = TempData["Message"].ToString();
                }
                else
                {
                    viewModel.ErrorMessage = TempData["Message"].ToString();
                }
            }

            return View(viewModel);
        }

        // POST: Home/Logout
        [HttpPost]
        public IActionResult Logout()
        {
            // Clear all session data
            HttpContext.Session.Clear();

            // Set success message
            TempData["Message"] = "You have been successfully logged out.";
            TempData["MessageType"] = "success";

            return RedirectToAction("Index");
        }

        // POST: Home/Login
        [HttpPost]
        public async Task<IActionResult> Login(LoginInputModel loginInput)
        {
            var viewModel = new IndexViewModel
            {
                LoginInput = loginInput,
                RegisterInput = new RegisterInputModel()
            };

            try
            {
                // Validate inputs
                if (string.IsNullOrWhiteSpace(loginInput.Username) ||
                    string.IsNullOrWhiteSpace(loginInput.Password))
                {
                    viewModel.ErrorMessage = "Please enter both username and password";
                    return View("Index", viewModel);
                }

                // Find user
                var user = await _context.Users
                    .FirstOrDefaultAsync(u => u.Username == loginInput.Username);

                if (user == null)
                {
                    viewModel.ErrorMessage = "Invalid username or password";
                    return View("Index", viewModel);
                }

                // Verify password
                if (!PasswordHasher.VerifyPassword(loginInput.Password, user.PasswordHash))
                {
                    viewModel.ErrorMessage = "Invalid username or password";
                    return View("Index", viewModel);
                }

                // Check if active
                if (!user.IsActive)
                {
                    viewModel.ErrorMessage = "Your account has been deactivated";
                    return View("Index", viewModel);
                }

                // Update last login
                user.LastLoginAt = DateTime.Now;
                await _context.SaveChangesAsync();

                // Create session
                HttpContext.Session.SetInt32("UserId", user.UserId);
                HttpContext.Session.SetString("Username", user.Username);
                HttpContext.Session.SetString("Email", user.Email);
                HttpContext.Session.SetString("FirstName", user.FirstName ?? "");
                HttpContext.Session.SetString("LastName", user.LastName ?? "");

                // Redirect to home page
                return RedirectToAction("HomePage");
            }
            catch (Exception ex)
            {
                viewModel.ErrorMessage = "Login error: " + ex.Message;
                return View("Index", viewModel);
            }
        }

        // POST: Home/Register
        [HttpPost]
        public async Task<IActionResult> Register(RegisterInputModel registerInput)
        {
            var viewModel = new IndexViewModel
            {
                LoginInput = new LoginInputModel(),
                RegisterInput = registerInput
            };

            try
            {
                // Clear any previous messages
                TempData.Remove("Message");
                TempData.Remove("MessageType");

                // Validate username
                if (string.IsNullOrWhiteSpace(registerInput.Username))
                {
                    TempData["ShowRegister"] = "true";
                    viewModel.ErrorMessage = "Username is required";
                    return View("Index", viewModel);
                }

                if (registerInput.Username.Length < 3)
                {
                    TempData["ShowRegister"] = "true";
                    viewModel.ErrorMessage = "Username must be at least 3 characters";
                    return View("Index", viewModel);
                }

                if (registerInput.Username.Length > 50)
                {
                    TempData["ShowRegister"] = "true";
                    viewModel.ErrorMessage = "Username must be less than 50 characters";
                    return View("Index", viewModel);
                }

                // Validate email
                if (string.IsNullOrWhiteSpace(registerInput.Email))
                {
                    TempData["ShowRegister"] = "true";
                    viewModel.ErrorMessage = "Email is required";
                    return View("Index", viewModel);
                }

                // Basic email validation
                if (!registerInput.Email.Contains("@") || !registerInput.Email.Contains("."))
                {
                    TempData["ShowRegister"] = "true";
                    viewModel.ErrorMessage = "Please enter a valid email address";
                    return View("Index", viewModel);
                }

                // Validate password
                if (string.IsNullOrWhiteSpace(registerInput.Password))
                {
                    TempData["ShowRegister"] = "true";
                    viewModel.ErrorMessage = "Password is required";
                    return View("Index", viewModel);
                }

                if (registerInput.Password.Length < 6)
                {
                    TempData["ShowRegister"] = "true";
                    viewModel.ErrorMessage = "Password must be at least 6 characters";
                    return View("Index", viewModel);
                }

                // Check password strength
                bool hasUppercase = false;
                bool hasLowercase = false;
                bool hasNumber = false;
                bool hasSpecial = false;

                foreach (char c in registerInput.Password)
                {
                    if (char.IsUpper(c)) hasUppercase = true;
                    if (char.IsLower(c)) hasLowercase = true;
                    if (char.IsDigit(c)) hasNumber = true;
                    if ("@$!%*?&".Contains(c)) hasSpecial = true;
                }

                if (!hasUppercase || !hasLowercase || !hasNumber || !hasSpecial)
                {
                    TempData["ShowRegister"] = "true";
                    viewModel.ErrorMessage = "Password must contain uppercase, lowercase, number, and special character (@$!%*?&)";
                    return View("Index", viewModel);
                }

                // Validate confirm password
                if (string.IsNullOrWhiteSpace(registerInput.ConfirmPassword))
                {
                    TempData["ShowRegister"] = "true";
                    viewModel.ErrorMessage = "Please confirm your password";
                    return View("Index", viewModel);
                }

                if (registerInput.Password != registerInput.ConfirmPassword)
                {
                    TempData["ShowRegister"] = "true";
                    viewModel.ErrorMessage = "Passwords do not match";
                    return View("Index", viewModel);
                }

                // Check if username already exists
                var existingUser = await _context.Users
                    .AnyAsync(u => u.Username == registerInput.Username);

                if (existingUser)
                {
                    TempData["ShowRegister"] = "true";
                    viewModel.ErrorMessage = "Username already exists. Please choose a different username.";
                    return View("Index", viewModel);
                }

                // Check if email already exists
                var existingEmail = await _context.Users
                    .AnyAsync(u => u.Email == registerInput.Email);

                if (existingEmail)
                {
                    TempData["ShowRegister"] = "true";
                    viewModel.ErrorMessage = "Email already registered. Please use a different email.";
                    return View("Index", viewModel);
                }

                // Create new user
                var newUser = new User
                {
                    Username = registerInput.Username.Trim(),
                    Email = registerInput.Email.Trim(),
                    FirstName = string.IsNullOrWhiteSpace(registerInput.FirstName) ? null : registerInput.FirstName.Trim(),
                    LastName = string.IsNullOrWhiteSpace(registerInput.LastName) ? null : registerInput.LastName.Trim(),
                    PasswordHash = PasswordHasher.HashPassword(registerInput.Password),
                    CreatedAt = DateTime.Now,
                    IsActive = true
                };

                // Add to database
                _context.Users.Add(newUser);

                // Save changes
                int result = await _context.SaveChangesAsync();

                if (result > 0)
                {
                    // Success - clear the ShowRegister flag
                    TempData.Remove("ShowRegister");

                    // Set success message
                    TempData["Message"] = "Account created successfully! Please login with your credentials.";
                    TempData["MessageType"] = "success";

                    return RedirectToAction("Index");
                }
                else
                {
                    TempData["ShowRegister"] = "true";
                    viewModel.ErrorMessage = "Failed to save user to database. Please try again.";
                    return View("Index", viewModel);
                }
            }
            catch (DbUpdateException dbEx)
            {
                TempData["ShowRegister"] = "true";
                viewModel.ErrorMessage = "Database error: " + (dbEx.InnerException?.Message ?? dbEx.Message);
                return View("Index", viewModel);
            }
            catch (Exception ex)
            {
                TempData["ShowRegister"] = "true";
                viewModel.ErrorMessage = "Error: " + ex.Message;
                return View("Index", viewModel);
            }
        }

        // GET: Home/HomePage (After successful login)
        public IActionResult HomePage()
        {
            // Check if user is logged in
            var userId = HttpContext.Session.GetInt32("UserId");

            if (userId == null)
            {
                TempData["Message"] = "Please login to access this page.";
                TempData["MessageType"] = "error";
                return RedirectToAction("Index");
            }

            // Get user info from session
            ViewBag.Username = HttpContext.Session.GetString("Username");
            ViewBag.Email = HttpContext.Session.GetString("Email");
            ViewBag.FirstName = HttpContext.Session.GetString("FirstName");
            ViewBag.LastName = HttpContext.Session.GetString("LastName");

            // Load success message if any
            if (TempData["Message"] != null)
            {
                var messageType = TempData["MessageType"]?.ToString();
                if (messageType == "success")
                {
                    ViewBag.SuccessMessage = TempData["Message"].ToString();
                }
            }

            return View();
        }

        public IActionResult Privacy()
        {
            return View();
        }

        [ResponseCache(Duration = 0, Location = ResponseCacheLocation.None, NoStore = true)]
        public IActionResult Error()
        {
            return View(new ErrorViewModel { RequestId = Activity.Current?.Id ?? HttpContext.TraceIdentifier });
        }
    }

    // ViewModel
    public class IndexViewModel
    {
        public LoginInputModel LoginInput { get; set; }
        public RegisterInputModel RegisterInput { get; set; }
        public string SuccessMessage { get; set; }
        public string ErrorMessage { get; set; }
    }

    // Input Models
    public class LoginInputModel
    {
        public string Username { get; set; }
        public string Password { get; set; }
    }

    public class RegisterInputModel
    {
        public string Username { get; set; }
        public string Email { get; set; }
        public string FirstName { get; set; }
        public string LastName { get; set; }
        public string Password { get; set; }
        public string ConfirmPassword { get; set; }
    }
}