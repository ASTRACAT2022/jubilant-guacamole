#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <ldns/ldns.h>

#define MAX_RECURSION_DEPTH 10 // Максимальная глубина рекурсии для предотвращения зацикливания

/**
 * @brief Рекурсивно разрешает имя хоста в адреса IPv4 (A записи).
 *
 * @param resolver Объект резолвера ldns.
 * @param name Имя хоста для разрешения.
 * @param depth Текущая глубина рекурсии.
 * @return ldns_rr_list* Список ресурсных записей (A), или NULL в случае ошибки/отсутствия данных.
 */
ldns_rr_list*
resolve_a_recursive(ldns_resolver *resolver, const char *name, int depth) {
    ldns_rr_list *result = NULL;
    ldns_rdf *domain_rdf = NULL;
    ldns_pkt *query_pkt = NULL;
    ldns_pkt *response_pkt = NULL;
    ldns_status status;

    if (depth > MAX_RECURSION_DEPTH) {
        fprintf(stderr, "Ошибка: Превышена максимальная глубина рекурсии для %s\n", name);
        return NULL;
    }

    // Преобразуем имя хоста в формат LDNS
    domain_rdf = ldns_dname_new_frm_str(name);
    if (!domain_rdf) {
        fprintf(stderr, "Ошибка: Не удалось преобразовать имя '%s'\n", name);
        return NULL;
    }

    // Отправляем рекурсивный запрос (LDNS_RD_SET) на A-запись
    status = ldns_resolver_query_status(
        &response_pkt,        // Указатель на указатель для получения ответа
        resolver,             // Наш резолвер
        domain_rdf,           // Доменное имя
        LDNS_RR_TYPE_A,       // Тип записи A
        LDNS_RR_CLASS_IN,     // Класс IN (Интернет)
        LDNS_RD           // Флаг рекурсии (LDNS_RD_SET в ldns_resolver_send_pkt)
    );

    if (status != LDNS_STATUS_OK) {
        fprintf(stderr, "Ошибка LDNS при запросе для %s: %s\n", name, ldns_get_errorstr_by_id(status));
        ldns_rdf_deep_free(domain_rdf);
        return NULL;
    }

    if (!response_pkt) {
        fprintf(stderr, "Ошибка: Не получен ответ от DNS-сервера для %s\n", name);
        ldns_rdf_deep_free(domain_rdf);
        return NULL;
    }

    // Проверяем код ответа
    ldns_pkt_rcode rcode = ldns_pkt_get_rcode(response_pkt);
    if (rcode != LDNS_RCODE_NOERROR) {
        fprintf(stderr, "DNS сервер вернул код ошибки %d для %s\n", rcode, name);
        ldns_pkt_free(response_pkt);
        ldns_rdf_deep_free(domain_rdf);
        return NULL;
    }


    // Извлекаем ответы (Answer section)
    ldns_rr_list *answers = ldns_pkt_answer(response_pkt);

    // Ищем A-записи в ответах
    if (answers) {
         // ldns_rr_list_rr_count возвращает size_t, сравниваем с 0
        if (ldns_rr_list_rr_count(answers) > 0) {
            result = ldns_rr_list_new();
            // Копируем найденные A-записи в результат
            for (size_t i = 0; i < ldns_rr_list_rr_count(answers); i++) {
                ldns_rr *rr = ldns_rr_list_rr(answers, i);
                if (ldns_rr_get_type(rr) == LDNS_RR_TYPE_A) {
                    ldns_rr_list_push_rr(result, ldns_rr_clone(rr));
                }
            }
            if (ldns_rr_list_rr_count(result) == 0) {
                 // Если в ответе не было A-записей, очищаем пустой список
                 ldns_rr_list_deep_free(result);
                 result = NULL;
            }
        }
    }

    // Если A-записей нет, проверяем Authority и Additional секции на предмет NS и glue-записей
    if (!result) {
        ldns_rr_list *authorities = ldns_pkt_authority(response_pkt);
        ldns_rr_list *additionals = ldns_pkt_additional(response_pkt);

        // Ищем NS-записи
        ldns_rr_list *ns_list = ldns_rr_list_new();
        if (authorities) {
            for (size_t i = 0; i < ldns_rr_list_rr_count(authorities); i++) {
                ldns_rr *rr = ldns_rr_list_rr(authorities, i);
                if (ldns_rr_get_type(rr) == LDNS_RR_TYPE_NS) {
                    ldns_rr_list_push_rr(ns_list, ldns_rr_clone(rr));
                }
            }
        }

        if (ldns_rr_list_rr_count(ns_list) > 0) {
            // Получаем IP-адреса NS из дополнительной секции (glue records)
            ldns_rr_list *ns_ips = ldns_rr_list_new();
            for (size_t i = 0; i < ldns_rr_list_rr_count(ns_list); i++) {
                ldns_rr *ns_rr = ldns_rr_list_rr(ns_list, i);
                ldns_rdf *ns_dname = ldns_rr_rdf(ns_rr, 0); // Первое поле NS-записи - имя сервера
                if (ns_dname) {
                    char *ns_name_str = ldns_rdf2str(ns_dname);
                    if (ns_name_str) {
                        // Ищем A-запись для NS в дополнительной секции
                        int found_glue = 0;
                        if (additionals) {
                            for (size_t j = 0; j < ldns_rr_list_rr_count(additionals); j++) {
                                ldns_rr *add_rr = ldns_rr_list_rr(additionals, j);
                                if (ldns_rr_get_type(add_rr) == LDNS_RR_TYPE_A && ldns_dname_compare(ns_dname, ldns_rr_owner(add_rr)) == 0) {
                                    // Найдена glue A-запись
                                    ldns_rr_list_push_rr(ns_ips, ldns_rr_clone(add_rr));
                                    found_glue = 1;
                                    break; // Переходим к следующему NS
                                }
                            }
                        }
                        // Если glue не было, рекурсивно разрешаем имя NS
                        if (!found_glue) {
                            ldns_rr_list *ns_a_records = resolve_a_recursive(resolver, ns_name_str, depth + 1);
                            if (ns_a_records) {
                                // Добавляем полученные адреса в список
                                for (size_t k = 0; k < ldns_rr_list_rr_count(ns_a_records); k++) {
                                     ldns_rr_list_push_rr(ns_ips, ldns_rr_clone(ldns_rr_list_rr(ns_a_records, k)));
                                }
                                ldns_rr_list_deep_free(ns_a_records);
                            } else {
                                fprintf(stderr, "Предупреждение: Не удалось разрешить NS %s\n", ns_name_str);
                            }
                        }
                        LDNS_FREE(ns_name_str); // Освобождаем строку, созданную ldns_rdf2str
                    }
                }
            }

            // Если удалось получить IP-адреса NS, создаем новый резолвер и делаем запрос напрямую
            if (ldns_rr_list_rr_count(ns_ips) > 0) {
                ldns_resolver *ns_resolver = ldns_resolver_new();
                if (ns_resolver) {
                    // Добавляем полученные IP-адреса NS в новый резолвер как серверы
                    for (size_t i = 0; i < ldns_rr_list_rr_count(ns_ips); i++) {
                        ldns_rr *a_rr = ldns_rr_list_rr(ns_ips, i);
                        if (ldns_rr_get_type(a_rr) == LDNS_RR_TYPE_A) {
                            ldns_rdf *a_rdf = ldns_rr_rdf(a_rr, 0); // Первое поле A-записи - адрес
                            if (a_rdf) {
                                ldns_resolver_push_nameserver(ns_resolver, ldns_rdf_clone(a_rdf));
                            }
                        }
                    }
                    // Отключаем рекурсию для нового резолвера (чтобы он спрашивал NS напрямую)
                    ldns_resolver_set_recursive(ns_resolver, false);

                    // Делаем запрос к одному из NS
                    // В реальном сервере нужно было бы пробовать несколько
                    ldns_pkt *ns_response_pkt = NULL;
                    status = ldns_resolver_query_status(
                        &ns_response_pkt,
                        ns_resolver,
                        domain_rdf,
                        LDNS_RR_TYPE_A,
                        LDNS_RR_CLASS_IN,
                        0 // Без флага рекурсии
                    );

                    if (status == LDNS_STATUS_OK && ns_response_pkt) {
                        ldns_rr_list *ns_answers = ldns_pkt_answer(ns_response_pkt);
                         if (ns_answers && ldns_rr_list_rr_count(ns_answers) > 0) {
                            result = ldns_rr_list_new();
                            for (size_t i = 0; i < ldns_rr_list_rr_count(ns_answers); i++) {
                                ldns_rr *rr = ldns_rr_list_rr(ns_answers, i);
                                if (ldns_rr_get_type(rr) == LDNS_RR_TYPE_A) {
                                    ldns_rr_list_push_rr(result, ldns_rr_clone(rr));
                                }
                            }
                            if (ldns_rr_list_rr_count(result) == 0) {
                                 ldns_rr_list_deep_free(result);
                                 result = NULL;
                            }
                        }
                        ldns_pkt_free(ns_response_pkt);
                    } else {
                        fprintf(stderr, "Ошибка при запросе к NS для %s: %s\n", name,
                                (status != LDNS_STATUS_OK) ? ldns_get_errorstr_by_id(status) : "Нет ответа");
                    }
                    ldns_resolver_deep_free(ns_resolver);
                }
            }
            ldns_rr_list_deep_free(ns_list);
            ldns_rr_list_deep_free(ns_ips);
        } else {
            // Нет NS записей в Authority секции
            fprintf(stderr, "Нет NS записей в Authority секции для %s\n", name);
        }
    }


    // Освобождение ресурсов
    ldns_pkt_free(response_pkt);
    ldns_rdf_deep_free(domain_rdf);

    return result; // Может быть NULL
}


int main(int argc, char *argv[]) {
    if (argc != 2) {
        fprintf(stderr, "Использование: %s <hostname>\n", argv[0]);
        exit(EXIT_FAILURE);
    }

    const char *hostname = argv[1];
    ldns_resolver *resolver = NULL;
    ldns_rr_list *a_records = NULL;
    ldns_status status;

    // Инициализация резолвера
    // ldns_resolver_new_frm_file(NULL) читает конфиг из /etc/resolv.conf
    status = ldns_resolver_new_frm_file(&resolver, NULL);
    if (status != LDNS_STATUS_OK) {
        fprintf(stderr, "Не удалось инициализировать резолвер: %s\n", ldns_get_errorstr_by_id(status));
        exit(EXIT_FAILURE);
    }

    // Включаем рекурсию для начального запроса
    ldns_resolver_set_recursive(resolver, true);

    printf("Разрешение имени: %s\n", hostname);

    // Выполняем рекурсивное разрешение
    a_records = resolve_a_recursive(resolver, hostname, 0);

    if (a_records) {
        printf("Найдены A-записи для %s:\n", hostname);
        for (size_t i = 0; i < ldns_rr_list_rr_count(a_records); i++) {
            ldns_rr *rr = ldns_rr_list_rr(a_records, i);
            // Печатаем RR в человекочитаемом формате
            ldns_rr_print(stdout, rr);
        }
        ldns_rr_list_deep_free(a_records);
    } else {
        printf("A-записи для %s не найдены или произошла ошибка.\n", hostname);
    }


    // Освобождение ресурсов резолвера
    ldns_resolver_deep_free(resolver);

    exit(EXIT_SUCCESS);
}
