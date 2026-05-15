using System.Globalization;
using System.Windows;
using System.Windows.Data;

namespace ZapretAdvisor;

[ValueConversion(typeof(bool), typeof(bool))]
public sealed class InvertBoolConverter : IValueConverter
{
    public object Convert(object value, Type t, object p, CultureInfo c) =>
        value is bool b && !b;

    public object ConvertBack(object value, Type t, object p, CultureInfo c) =>
        value is bool b && !b;
}

[ValueConversion(typeof(bool), typeof(Visibility))]
public sealed class BoolToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type t, object p, CultureInfo c) =>
        value is true ? Visibility.Visible : Visibility.Collapsed;

    public object ConvertBack(object value, Type t, object p, CultureInfo c) =>
        throw new NotSupportedException();
}

/// <summary>
/// Returns Visible when action != "suppress", Collapsed otherwise.
/// </summary>
[ValueConversion(typeof(string), typeof(Visibility))]
public sealed class NotSuppressToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type t, object p, CultureInfo c) =>
        value is string s && s == "suppress" ? Visibility.Collapsed : Visibility.Visible;

    public object ConvertBack(object value, Type t, object p, CultureInfo c) =>
        throw new NotSupportedException();
}
