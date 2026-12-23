FROM php:8.4-apache
RUN docker-php-ext-install pdo_mysql && a2enmod rewrite
RUN printf 'post_max_size=12M\nupload_max_filesize=12M\nmemory_limit=128M\nmax_execution_time=30\nexpose_php=Off\n' > /usr/local/etc/php/conf.d/cybershield.ini
COPY 000-default.conf /etc/apache2/sites-available/000-default.conf
COPY .htaccess /var/www/html/.htaccess
COPY index.php /var/www/html/index.php
EXPOSE 80

