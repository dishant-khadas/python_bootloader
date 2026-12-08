"""
Error Page for Python Bootloader Application.

Generic error display page that shows error title, message, and
a back button to return to the previous page.
"""

import ttkbootstrap as ttk
from ttkbootstrap.constants import DANGER, SECONDARY
from utils.logger import logger

MAX_ERROR_MESSAGE_LENGTH = 400


class ErrorPage(ttk.Frame):
    """
    Generic error display page.
    
    Shows error information with customizable title and message,
    plus a back button to return to a specified page.
    
    Attributes:
        controller: Reference to the main App controller.
        return_frame: Page class to return to on back button.
    """
    
    def __init__(self, parent, controller):
        """
        Initialize the error page.
        
        Args:
            parent: Parent tkinter widget.
            controller: Main App controller for navigation.
        """
        super().__init__(parent)
        self.controller = controller
        lm = controller.lm

        container = ttk.Frame(self, padding=lm.scaled(30))
        container.pack(expand=True)

        wrap_width = lm.scaled(380)

        self.title_label = ttk.Label(
            container, text="Error", font=lm.font(18),
            bootstyle=DANGER, wraplength=wrap_width, justify="center"
        )
        self.title_label.pack(pady=(0, lm.scaled(12)))

        self.message_label = ttk.Label(
            container, text="", font=lm.font(12),
            foreground="#020202", wraplength=wrap_width,
            justify="center"
        )
        self.message_label.pack(pady=(0, lm.scaled(20)))

        ttk.Button(
            container, text="Back", bootstyle=SECONDARY,
            padding=lm.scaled(12), command=self.go_back
        ).pack()

        self.return_frame = None

    def set_error(self, title, message, return_frame=None):
        """
        Set the error details to display.
        
        Args:
            title (str): Error title/heading.
            message (str): Detailed error message.
            return_frame: Page class to navigate to on back button.
        """
        safe_title = str(title).strip() if title else "Error"
        safe_message = str(message).strip() if message else "An unexpected error occurred."

        if len(safe_message) > MAX_ERROR_MESSAGE_LENGTH:
            safe_message = safe_message[:MAX_ERROR_MESSAGE_LENGTH - 3].rstrip() + "..."

        self.title_label.config(text=safe_title)
        self.message_label.config(text=safe_message)
        self.return_frame = return_frame

    def go_back(self):
        """Navigate back to the return frame, falling back to LoginPage if unset."""
        target = self.return_frame
        if target is None:
            from pages.login_page import LoginPage
            logger.warning("ErrorPage.go_back called with return_frame=None; falling back to LoginPage")
            target = LoginPage
        self.controller.show_frame(target)
