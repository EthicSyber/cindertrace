

class TrueColors:
    # --- Foreground (Text) Colors ---
    """24-bit colour codes (exact colours; most modern terminals)."""

    Red: str = "\033[38;2;220;38;38m"
    Orange: str = "\033[38;2;249;115;22m"
    Yellow: str = "\033[38;2;234;179;8m"
    Green: str = "\033[38;2;34;197;94m"
    Cyan: str = "\033[38;2;6;182;212m"
    Blue: str = "\033[38;2;59;130;246m"
    Magenta: str = "\033[38;2;168;85;247m"
    White: str = "\033[38;2;248;250;252m"
    Black: str = "\033[38;2;15;23;42m"

    # --- Background Colors (48;2;... formula) ---
    BgRed: str = "\033[48;2;220;38;38m"
    BgOrange: str = "\033[48;2;249;115;22m"
    BgYellow: str = "\033[48;2;234;179;8m"
    BgGreen: str = "\033[48;2;34;197;94m"
    BgCyan: str = "\033[48;2;6;182;212m"
    BgBlue: str = "\033[48;2;59;130;246m"
    BgMagenta: str = "\033[48;2;168;85;247m"
    BgWhite: str = "\033[48;2;248;250;252m"
    BgBlack: str = "\033[48;2;15;23;42m"

class StandardColors:
    """Standard 16-color ANSI codes (Widest compatibility, works everywhere)"""
    # --- Foreground (Text) Colors ---
    Red: str = "\033[31m"
    Orange: str = "\033[33m"  # Standard ANSI lacks orange; falls back to yellow/brown
    Yellow: str = "\033[93m"  # High-intensity yellow
    Green: str = "\033[32m"
    Cyan: str = "\033[36m"
    Blue: str = "\033[34m"
    Magenta: str = "\033[35m"
    White: str = "\033[37m"
    Black: str = "\033[30m"

    # --- Background Colors ---
    BgRed: str = "\033[41m"
    BgOrange: str = "\033[43m"
    BgYellow: str = "\033[103m"
    BgGreen: str = "\033[42m"
    BgCyan: str = "\033[46m"
    BgBlue: str = "\033[44m"
    BgMagenta: str = "\033[45m"
    BgWhite: str = "\033[47m"
    BgBlack: str = "\033[40m"

class Palette256Colors:
    """256-color lookup table codes (\033[38;5;Xm format)"""
    # --- Foreground (Text) Colors ---
    Red: str = "\033[38;5;196m"
    Orange: str = "\033[38;5;208m"
    Yellow: str = "\033[38;5;226m"
    Green: str = "\033[38;5;40m"
    Cyan: str = "\033[38;5;39m"
    Blue: str = "\033[38;5;21m"
    Magenta: str = "\033[38;5;127m"
    White: str = "\033[38;5;255m"
    Black: str = "\033[38;5;234m"

    # --- Background Colors ---
    BgRed: str = "\033[48;5;196m"
    BgOrange: str = "\033[48;5;208m"
    BgYellow: str = "\033[48;5;226m"
    BgGreen: str = "\033[48;5;40m"
    BgCyan: str = "\033[48;5;39m"
    BgBlue: str = "\033[48;5;21m"
    BgMagenta: str = "\033[48;5;127m"
    BgWhite: str = "\033[48;5;255m"
    BgBlack: str = "\033[48;5;234m"

class FormattingStyles:
    """Reset, bold, dim and underline codes."""

    Reset:str = "\033[0m"
    Bold:str = "\033[1m"
    Dim: str = "\033[2m"
    Underline: str = "\033[4m"

class ColorRegistry:
    # -- Formatting Styles --
    FormatStyle = FormattingStyles

    # --- Namespaced Color Sets ---
    TrueColor = TrueColors
    StandardColor = StandardColors
    PaletteColor = Palette256Colors

    @classmethod
    def to_dict(cls, color_style:str = "TrueColor", include_format_styles=True):
        """Colour name -> escape code for one palette ('TrueColor', 'StandardColor' or 'PaletteColor'), plus styles."""
        registered_style = getattr(cls, color_style, None)

        if registered_style is None:
            return {}
        
        style_source = vars(registered_style)
        styles = cls.filter_dict(style_source)

        if include_format_styles:
            format_style_source = vars(cls.FormatStyle)
            styles.update(cls.filter_dict(format_style_source))
        
        return styles
    
    @staticmethod
    def filter_dict(dictionary, startswith_="__"):
        """A dict without the keys that start with ``startswith_`` (used to drop dunder names)."""
        return {k:v for k,v in dictionary.items() if not str(k).startswith(startswith_)}