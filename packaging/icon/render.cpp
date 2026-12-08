// Renders the icon's SVG at the sizes a macOS iconset holds, for iconutil:
//   icon_render <svg> <dir.iconset>
// The SVG is the only source of the icon: nothing drawn here.

#include <QCoreApplication>
#include <QDir>
#include <QImage>
#include <QPainter>
#include <QSvgRenderer>

#include <cstdio>

using namespace Qt::StringLiterals;

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    const QStringList args = app.arguments();
    if (args.size() != 3) {
        std::fprintf(stderr, "usage: icon_render <svg> <dir.iconset>\n");
        return 2;
    }
    QSvgRenderer svg(args[1]);
    if (!svg.isValid()) {
        std::fprintf(stderr, "icon_render: cannot read %s\n", qPrintable(args[1]));
        return 1;
    }
    const QDir dir(args[2]);
    if (!QDir().mkpath(dir.path()))
        return 1;

    const struct
    {
        int pixels;
        const char *name;
    } sizes[] = {
        {16, "16x16"},     {32, "16x16@2x"},   {32, "32x32"},     {64, "32x32@2x"},     {128, "128x128"},
        {256, "128x128@2x"}, {256, "256x256"}, {512, "256x256@2x"}, {512, "512x512"}, {1024, "512x512@2x"},
    };
    for (const auto &size : sizes) {
        QImage image(size.pixels, size.pixels, QImage::Format_ARGB32_Premultiplied);
        image.fill(Qt::transparent);
        QPainter painter(&image);
        painter.setRenderHints(QPainter::Antialiasing | QPainter::SmoothPixmapTransform);
        svg.render(&painter, QRectF(0, 0, size.pixels, size.pixels));
        painter.end();
        const QString file = dir.filePath(u"icon_%1.png"_s.arg(QLatin1StringView(size.name)));
        if (!image.save(file, "PNG")) {
            std::fprintf(stderr, "icon_render: cannot write %s\n", qPrintable(file));
            return 1;
        }
    }
    return 0;
}
