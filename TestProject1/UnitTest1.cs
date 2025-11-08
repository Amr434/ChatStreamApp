using System;
using System.Diagnostics;
using NUnit.Framework;
using NUnit.Framework.Internal;
using OpenQA.Selenium;
using OpenQA.Selenium.Chrome;
using OpenQA.Selenium.Firefox;
using WebDriverManager;
using WebDriverManager.DriverConfigs.Impl;

namespace AutoItExample
{
    [TestFixture]
    public class WindowsAuthTest
    {
        private const string AdminUrl = "https://digitalbanking.ebseg.com:7200/DigitalBankingCustom2/eBankApplication/eBAnkAdminPortal/index.html#/";

        [Test]
        public void HandleWindowsAuthPopup()
        {
            new DriverManager().SetUpDriver(new FirefoxConfig());
            IWebDriver driver = new FirefoxDriver();

            try
            {
                Console.WriteLine("Starting browser...");

                // Navigate to URL first
                driver.Navigate().GoToUrl(AdminUrl);
                Console.WriteLine("Navigated to URL, waiting for popup...");

                // Wait a moment for the page to start loading
                System.Threading.Thread.Sleep(2000);

             
                    Console.WriteLine("Starting AutoIt handler...");
                    var authProcess = Process.Start(@"C:\AutoTool\HandlAuth.exe");

                    // Wait for AutoIt to complete
                    Console.WriteLine("Waiting for authentication...");
                    authProcess.WaitForExit(45000); // Wait up to 45 seconds

                    Console.WriteLine("AutoIt finished. Checking result...");
                    System.Threading.Thread.Sleep(3000);
                
               

               
                Console.ReadLine();
            }
            finally
            {
                driver.Quit();
            }
        }


     
    }
} 

